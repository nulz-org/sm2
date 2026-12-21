"""Protocol channels layered over ``Sm2Device``: hardware ISO-TP and K-Line."""

from __future__ import annotations

import time
from collections import deque
from typing import TYPE_CHECKING, Literal

from nulz_sm2.errors import (
    Sm2Error,
    Sm2InvalidParameterError,
    Sm2ProtocolError,
    Sm2TimeoutError,
)
from nulz_sm2.kline import (
    SUART_MAX_SHUTTLE_TX_WORDS,
    FastInitTimings,
    FiveBaudResult,
    FiveBaudTimings,
    append_kline_checksum,
    encode_suart_tx_words,
    extract_suart_messages,
    verify_and_strip_kline_checksum,
)
from nulz_sm2.protocol import (
    CAN_MAX_SHUTTLE_TX_BLOCKS,
    CanStatusEventType,
    FifoClearMask,
    FiveBaudFlags,
    Sm2CanFrame,
    SuartWordFlag,
    can_frame_block_count,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from nulz_sm2.device import Sm2Device

NRC_RESPONSE_PENDING = 0x78
_USB_SHUTTLE_TIMEOUT_FLOOR_S = 0.5
_DEFAULT_FAST_INIT_TIMINGS = FastInitTimings()


def _pad_can_frame(data: bytes, *, pad_byte: int = 0x00, length: int = 8) -> bytes:
    if len(data) >= length:
        return data
    return data + bytes((pad_byte & 0xFF,)) * (length - len(data))


class Sm2IsoTpChannel:
    """ISO 15765-2 transport channel backed by SM2 Pro hardware ISO-TP."""

    def __init__(  # noqa: PLR0913
        self,
        device: Sm2Device,
        *,
        bus_idx: int = 0,
        tx_id: int = 0x7E0,
        rx_id: int = 0x7E8,
        is_extended_id: bool = False,
        pad_frame: bool = True,
        pad_byte: int = 0x00,
        ext_addr: tuple[int, int] | None = None,
        mode: Literal["j2534_hw_fc", "sync_0b"] = "j2534_hw_fc",
        n_cr_timeout_s: float = 1.0,
        pending_timeout_s: float = 5.0,
        max_pending_s: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.device = device
        self.bus_idx = int(bus_idx)
        self.tx_id = int(tx_id)
        self.rx_id = int(rx_id)
        self.is_extended_id = bool(is_extended_id)
        self.pad_frame = bool(pad_frame)
        self.pad_byte = int(pad_byte) & 0xFF
        self.ext_addr = ext_addr  # (rx_ext_addr, tx_ext_addr)
        self.mode = mode
        self.n_cr_timeout_s = float(n_cr_timeout_s)
        self.pending_timeout_s = float(pending_timeout_s)
        self.max_pending_s = float(max_pending_s)
        self._clock = clock
        self._sleep = sleep
        self._rx_queue: deque[Sm2CanFrame] = deque()

    def flush(self) -> None:
        """Clear queued RX frames in both the adapter FIFO and host buffer."""
        self._rx_queue.clear()
        clear_bit = (
            FifoClearMask.CAN0_RX,
            FifoClearMask.CAN1_RX,
            FifoClearMask.CAN2_RX,
        )[self.bus_idx]
        self.device.clear_fifos(clear_bit)

    def _build_tx_frames(self, pdu: bytes) -> list[Sm2CanFrame]:
        """Segment ``pdu`` into SF or FF + CF frames (MCU paces CF via ``filter_type=2``)."""
        raw = bytes(pdu)
        if not raw or len(raw) > 0x0FFF:
            raise Sm2InvalidParameterError(f"ISO-TP PDU length must be 1..4095, got {len(raw)}")
        prefix = bytes((self.ext_addr[1] & 0xFF,)) if self.ext_addr is not None else b""
        ext_flag = self.ext_addr is not None
        max_sf = 7 - len(prefix)
        frames: list[Sm2CanFrame] = []

        if len(raw) <= max_sf:
            body = prefix + bytes((len(raw) & 0x0F,)) + raw
            if self.pad_frame:
                body = _pad_can_frame(body, pad_byte=self.pad_byte)
            frames.append(
                Sm2CanFrame(
                    arbitration_id=self.tx_id,
                    data=body,
                    is_extended_id=self.is_extended_id,
                    ext_addr_flag=ext_flag,
                    bus_idx=self.bus_idx,
                )
            )
            return frames

        ff_cap = 6 - len(prefix)
        total = len(raw)
        ff_body = prefix + bytes((0x10 | ((total >> 8) & 0x0F), total & 0xFF)) + raw[:ff_cap]
        frames.append(
            Sm2CanFrame(
                arbitration_id=self.tx_id,
                data=ff_body,
                is_extended_id=self.is_extended_id,
                ext_addr_flag=ext_flag,
                bus_idx=self.bus_idx,
            )
        )
        offset = ff_cap
        sn = 1
        cf_cap = 7 - len(prefix)
        while offset < total:
            chunk = raw[offset : offset + cf_cap]
            cf_body = prefix + bytes((0x20 | (sn & 0x0F),)) + chunk
            if self.pad_frame:
                cf_body = _pad_can_frame(cf_body, pad_byte=self.pad_byte)
            frames.append(
                Sm2CanFrame(
                    arbitration_id=self.tx_id,
                    data=cf_body,
                    is_extended_id=self.is_extended_id,
                    ext_addr_flag=ext_flag,
                    bus_idx=self.bus_idx,
                )
            )
            offset += cf_cap
            sn = (sn + 1) & 0x0F
        return frames

    def _handle_status_event(self, frame: Sm2CanFrame) -> None:
        ev = frame.status_event_type
        if (
            ev == CanStatusEventType.ISOTP_TX_ERROR
            and frame.arbitration_id == self.tx_id
            and frame.is_extended_id == self.is_extended_id
            and (
                self.ext_addr is None
                or (bool(frame.data) and frame.data[0] == (self.ext_addr[1] & 0xFF))
            )
        ):
            raise Sm2ProtocolError(
                f"adapter reported ISO-TP TX abort/N_Bs error on 0x{self.tx_id:X}"
            )
        rx_id_matches = (
            frame.arbitration_id == self.rx_id and frame.is_extended_id == self.is_extended_id
        ) or (frame.arbitration_id == 0 and not frame.is_extended_id)
        rx_ea_matches = self.ext_addr is None or (
            bool(frame.data) and frame.data[0] == (self.ext_addr[0] & 0xFF)
        )
        if ev == CanStatusEventType.ISOTP_RX_ERROR and rx_id_matches and rx_ea_matches:
            raise Sm2TimeoutError(
                f"adapter reported ISO-TP RX abort/N_Cr error on 0x{self.rx_id:X}"
            )

    def _next_rx_frame(self, deadline: float) -> Sm2CanFrame | None:
        while True:
            while self._rx_queue:
                frame = self._rx_queue.popleft()
                if frame.is_status_event:
                    self._handle_status_event(frame)
                    continue
                if (
                    frame.arbitration_id == self.rx_id
                    and frame.is_extended_id == self.is_extended_id
                ):
                    if self.ext_addr is not None and (
                        not frame.data or frame.data[0] != (self.ext_addr[0] & 0xFF)
                    ):
                        continue
                    return frame
            rem = deadline - self._clock()
            if rem <= 0.0:
                return None
            polled = self.device.recv_can_frames(
                self.bus_idx,
                max_frames=256,
                timeout_s=min(rem, 0.05),
                poll_interval_s=0.001,
            )
            self._rx_queue.extend(polled)

    def _take_tx_batch(self, frames: Sequence[Sm2CanFrame], start: int, max_blocks: int) -> int:
        used = 0
        idx = start
        while idx < len(frames):
            blocks = can_frame_block_count(len(frames[idx].data))
            if used + blocks > max_blocks:
                break
            used += blocks
            idx += 1
        return idx

    def _drain_tx_status_events(self, frames: Sequence[Sm2CanFrame]) -> None:
        for frame in frames:
            if frame.is_status_event:
                self._handle_status_event(frame)
            else:
                self._rx_queue.append(frame)

    def _sync_0b_usb_timeout(self, timeout_s: float, *, include_rx: bool) -> float:
        # Ensure USB Bulk IN waits longer than the MCU's configured 0x0B timeout so a
        # delayed no-response reply cannot remain unread on the half-duplex pipe.
        can0 = self.device.config.can0
        mcu_ms = (
            max(can0.tx_timeout_param, can0.rx_timeout_param)
            if include_rx
            else can0.tx_timeout_param
        )
        floor_s = max(self.n_cr_timeout_s if include_rx else 0.0, mcu_ms / 1000.0) + 0.5
        return max(float(timeout_s), floor_s)

    def send_pdu(self, pdu: bytes, *, timeout_s: float = 2.0) -> None:
        """Send one ISO-TP PDU with hardware TX FIFO backpressure (``can_tx_free`` blocks)."""
        if self.mode == "sync_0b":
            if not pdu:
                raise Sm2InvalidParameterError("ISO-TP PDU length must be 1..4095, got 0")
            self.device.isotp_exchange_sync(
                tx_id=self.tx_id,
                rx_id=self.rx_id,
                pdu=pdu,
                is_extended_id=self.is_extended_id,
                tx_ext_addr=self.ext_addr[1] if self.ext_addr else 0,
                rx_ext_addr=self.ext_addr[0] if self.ext_addr else 0,
                extended_addressing=self.ext_addr is not None,
                wait_for_response=False,
                timeout_s=self._sync_0b_usb_timeout(timeout_s, include_rx=False),
            )
            return

        frames = self._build_tx_frames(pdu)
        deadline = self._clock() + max(0.1, float(timeout_s))
        idx = 0
        while idx < len(frames):
            needed = can_frame_block_count(len(frames[idx].data))
            tx_free = self.device.last_fifo_status.can_tx_free(self.bus_idx)
            if tx_free < needed:
                rem = deadline - self._clock()
                if rem <= 0.0:
                    raise Sm2TimeoutError(
                        f"ISO-TP TX FIFO full on CAN{self.bus_idx} "
                        f"(need {needed} blocks, have {tx_free})"
                    )
                status, rx = self.device.can_shuttle(
                    self.bus_idx,
                    (),
                    max_rx_frames=256,
                    timeout_s=max(_USB_SHUTTLE_TIMEOUT_FLOOR_S, min(rem, 1.0)),
                )
                self._drain_tx_status_events(rx)
                tx_free = status.can_tx_free(self.bus_idx)
                if tx_free < needed:
                    self._sleep(min(0.002, max(0.0, deadline - self._clock())))
                    continue

            budget = min(CAN_MAX_SHUTTLE_TX_BLOCKS, tx_free)
            end = self._take_tx_batch(frames, idx, budget)
            usb_timeout = max(_USB_SHUTTLE_TIMEOUT_FLOOR_S, deadline - self._clock())
            _status, rx = self.device.can_shuttle(
                self.bus_idx, frames[idx:end], max_rx_frames=256, timeout_s=usb_timeout
            )
            self._drain_tx_status_events(rx)
            idx = end

    def _decode_sf(self, frame_len: int, data: bytes, raw_frame: bytes) -> bytes:
        if frame_len > 8:
            if (data[0] & 0x0F) != 0 or len(data) < 2:
                raise Sm2ProtocolError(f"invalid CAN-FD ISO-TP SF header in {raw_frame.hex()}")
            sf_len = data[1]
            if sf_len == 0 or sf_len > len(data) - 2:
                raise Sm2ProtocolError(
                    f"invalid CAN-FD ISO-TP SF length {sf_len} in frame {raw_frame.hex()}"
                )
            return data[2 : 2 + sf_len]
        sf_len = data[0] & 0x0F
        if sf_len == 0 or sf_len > len(data) - 1:
            raise Sm2ProtocolError(f"invalid ISO-TP SF length {sf_len} in frame {raw_frame.hex()}")
        return data[1 : 1 + sf_len]

    def _parse_ff_header(self, first_frame: Sm2CanFrame, ea_off: int) -> tuple[int, bytearray]:
        frame_len = len(first_frame.data)
        first_data = first_frame.data[ea_off:]
        if frame_len < 8 or len(first_data) < 2:
            raise Sm2ProtocolError("truncated ISO-TP FF frame")
        total_len = ((first_data[0] & 0x0F) << 8) | first_data[1]
        if total_len == 0:
            if len(first_data) < 6:
                raise Sm2ProtocolError("truncated ISO-TP 32-bit FF frame")
            total_len = int.from_bytes(first_data[2:6], "big")
            if total_len < 0x1000:
                raise Sm2ProtocolError(f"invalid ISO-TP 32-bit FF length {total_len}")
            return total_len, bytearray(first_data[6:])
        min_ff = (8 - ea_off) if frame_len <= 8 else (frame_len - ea_off - 1)
        if total_len < min_ff or total_len > 0x0FFF:
            raise Sm2ProtocolError(f"invalid ISO-TP FF length {total_len}")
        return total_len, bytearray(first_data[2:])

    def _recv_multiframe(self, first_frame: Sm2CanFrame, ea_off: int) -> bytes | None:
        total_len, buf = self._parse_ff_header(first_frame, ea_off)
        expected_sn = 1
        while len(buf) < total_len:
            cf = self._next_rx_frame(self._clock() + self.n_cr_timeout_s)
            if cf is None:
                raise Sm2TimeoutError(
                    f"ISO-TP N_Cr timeout at {len(buf)}/{total_len} bytes "
                    f"(expected SN={expected_sn})"
                )
            cf_data = cf.data[ea_off:]
            if not cf_data:
                continue
            cf_pci = (cf_data[0] >> 4) & 0x0F
            if cf_pci in (0x0, 0x1):
                # ISO 15765-2 Table 20: unexpected SF/FF aborts current RX and starts a new PDU
                self._rx_queue.appendleft(cf)
                return None
            if cf_pci != 0x2:
                continue
            sn = cf_data[0] & 0x0F
            if sn != expected_sn:
                raise Sm2ProtocolError(
                    f"ISO-TP sequence mismatch: got SN={sn}, expected SN={expected_sn}"
                )
            buf.extend(cf_data[1:])
            expected_sn = (expected_sn + 1) & 0x0F
        return bytes(buf[:total_len])

    def recv_pdu(self, *, timeout_s: float = 2.0) -> bytes:
        """Receive one reassembled ISO-TP PDU (MCU sends FC automatically on RX FF)."""
        if self.mode == "sync_0b":
            raise Sm2Error("recv_pdu() is not supported in sync_0b mode; use request()")

        deadline = self._clock() + max(0.0, float(timeout_s))
        ea_off = 1 if self.ext_addr is not None else 0

        while True:
            frame = self._next_rx_frame(deadline)
            if frame is None:
                raise Sm2TimeoutError(f"ISO-TP RX timeout waiting for 0x{self.rx_id:X}")
            data = frame.data[ea_off:]
            if not data:
                continue
            pci = (data[0] >> 4) & 0x0F
            if pci == 0x0:
                return self._decode_sf(len(frame.data), data, frame.data)
            if pci == 0x1:
                reassembled = self._recv_multiframe(frame, ea_off)
                if reassembled is not None:
                    return reassembled

    def request(self, pdu: bytes, *, timeout_s: float = 2.0) -> bytes:
        """Send one diagnostic request PDU and wait for the final response (handling NRC 0x78)."""
        if not pdu:
            raise Sm2InvalidParameterError("ISO-TP request PDU must not be empty")
        req_sid = pdu[0]

        if self.mode == "sync_0b":
            return self.device.isotp_exchange_sync(
                tx_id=self.tx_id,
                rx_id=self.rx_id,
                pdu=pdu,
                is_extended_id=self.is_extended_id,
                tx_ext_addr=self.ext_addr[1] if self.ext_addr else 0,
                rx_ext_addr=self.ext_addr[0] if self.ext_addr else 0,
                extended_addressing=self.ext_addr is not None,
                wait_for_response=True,
                timeout_s=self._sync_0b_usb_timeout(timeout_s, include_rx=True),
            )

        self.send_pdu(pdu, timeout_s=timeout_s)
        pending_deadline = self._clock() + self.max_pending_s
        wait_s = float(timeout_s)
        while True:
            resp = self.recv_pdu(timeout_s=wait_s)
            if (
                len(resp) >= 3
                and resp[0] == 0x7F
                and resp[1] == req_sid
                and resp[2] == NRC_RESPONSE_PENDING
            ):
                rem = pending_deadline - self._clock()
                if rem <= 0.0:
                    raise Sm2TimeoutError(
                        f"ECU stayed in NRC 0x78 ResponsePending past {self.max_pending_s:.1f}s"
                    )
                wait_s = min(self.pending_timeout_s, rem)
                continue
            return resp

    def sniff_can_frame(self, can_id: int, timeout_s: float) -> bytes | None:
        """Wait briefly for a raw CAN frame matching ``can_id`` on this bus."""
        deadline = self._clock() + max(0.0, float(timeout_s))
        while True:
            for idx, frame in enumerate(self._rx_queue):
                if not frame.is_status_event and frame.arbitration_id == can_id:
                    del self._rx_queue[idx]
                    return frame.data
            rem = deadline - self._clock()
            if rem <= 0.0:
                return None
            polled = self.device.recv_can_frames(
                self.bus_idx,
                max_frames=128,
                timeout_s=min(rem, 0.05),
                poll_interval_s=0.001,
            )
            matched: bytes | None = None
            for frame in polled:
                if frame.is_status_event:
                    continue
                if matched is None and frame.arbitration_id == can_id:
                    matched = frame.data
                else:
                    self._rx_queue.append(frame)
            if matched is not None:
                return matched


class Sm2KLineChannel:
    """ISO 9141 / ISO 14230 K-Line channel over SM2 Pro SUART."""

    def __init__(
        self,
        device: Sm2Device,
        *,
        no_checksum: bool = False,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.device = device
        self.no_checksum = bool(no_checksum)
        self._clock = clock
        self._sleep = sleep
        self._rx_partial = bytearray()
        self._rx_messages: deque[bytes] = deque()

    def flush(self) -> None:
        self._rx_partial.clear()
        self._rx_messages.clear()
        self.device.clear_fifos(FifoClearMask.ALL_SUART)

    def five_baud_init(
        self,
        target_address: int,
        *,
        flags: FiveBaudFlags = FiveBaudFlags.ISO9141,
        timings: FiveBaudTimings | None = None,
        extra_rx_bytes: int = 1,
        timeout_s: float = 5.0,
    ) -> FiveBaudResult:
        return self.device.kline_five_baud_init(
            target_address,
            flags=flags,
            timings=timings,
            extra_rx_bytes=extra_rx_bytes,
            timeout_s=timeout_s,
        )

    def fast_init(
        self,
        tx_msg: bytes,
        *,
        timings: FastInitTimings | None = _DEFAULT_FAST_INIT_TIMINGS,
        timeout_s: float = 5.0,
    ) -> bytes:
        return self.device.kline_fast_init(
            tx_msg,
            timings=timings,
            append_checksum=not self.no_checksum,
            verify_response_checksum=not self.no_checksum,
            timeout_s=timeout_s,
        )

    def _ingest_words(self, words: Sequence[int]) -> None:
        if not words:
            return
        prefix_words = [SuartWordFlag.DATA_BYTE | b for b in self._rx_partial]
        msgs, trailing = extract_suart_messages(prefix_words + list(words))
        self._rx_partial = trailing
        self._rx_messages.extend(msgs)

    def send(self, payload: bytes, *, timeout_s: float = 2.0) -> None:
        """Send one K-Line message via ``0x1D`` with SUART TX FIFO backpressure."""
        if not payload:
            raise Sm2InvalidParameterError("K-Line payload must not be empty")
        wire = bytes(payload) if self.no_checksum else append_kline_checksum(payload)
        tx_words = encode_suart_tx_words(wire)
        deadline = self._clock() + max(0.1, float(timeout_s))
        idx = 0
        while idx < len(tx_words):
            tx_free = self.device.last_fifo_status.suart_tx_free
            if tx_free <= 0:
                rem = deadline - self._clock()
                if rem <= 0.0:
                    raise Sm2TimeoutError("SUART TX FIFO full waiting to send K-Line frame")
                status, rx_words = self.device.suart_shuttle(
                    (),
                    max_rx_words=512,
                    timeout_s=max(_USB_SHUTTLE_TIMEOUT_FLOOR_S, min(rem, 1.0)),
                )
                self._ingest_words(rx_words)
                tx_free = status.suart_tx_free
                if tx_free <= 0:
                    self._sleep(min(0.005, max(0.0, deadline - self._clock())))
                    continue
            batch_len = min(tx_free, SUART_MAX_SHUTTLE_TX_WORDS, len(tx_words) - idx)
            usb_timeout = max(_USB_SHUTTLE_TIMEOUT_FLOOR_S, deadline - self._clock())
            _status, rx_words = self.device.suart_shuttle(
                tx_words[idx : idx + batch_len],
                max_rx_words=512,
                timeout_s=usb_timeout,
            )
            self._ingest_words(rx_words)
            idx += batch_len

    def recv(self, *, timeout_s: float = 1.0, poll_interval_s: float = 0.005) -> bytes:
        """Receive one complete K-Line message delimited by ``P1_MAX`` (``0x1000`` gap word)."""
        deadline = self._clock() + max(0.0, float(timeout_s))
        while True:
            if self._rx_messages:
                raw = self._rx_messages.popleft()
                return raw if self.no_checksum else verify_and_strip_kline_checksum(raw)
            rem = deadline - self._clock()
            if rem <= 0.0:
                if self._rx_partial:
                    raw = bytes(self._rx_partial)
                    self._rx_partial.clear()
                    return raw if self.no_checksum else verify_and_strip_kline_checksum(raw)
                raise Sm2TimeoutError("K-Line RX timeout waiting for ECU message")
            _status, rx_words = self.device.suart_shuttle(
                (),
                max_rx_words=512,
                timeout_s=max(_USB_SHUTTLE_TIMEOUT_FLOOR_S, min(rem, 1.0)),
            )
            self._ingest_words(rx_words)
            if not self._rx_messages and poll_interval_s > 0.0:
                self._sleep(min(poll_interval_s, max(0.0, deadline - self._clock())))

    def request(self, payload: bytes, *, timeout_s: float = 1.0) -> bytes:
        """Send one K-Line request and return the next response frame."""
        self.send(payload, timeout_s=timeout_s)
        return self.recv(timeout_s=timeout_s)
