"""End-to-end tests for ``Sm2UsbTransport``, ``Sm2Device``, ISO-TP, K-Line, and ``Sm2CanBus``."""

from __future__ import annotations

import struct
from collections import deque
from typing import TYPE_CHECKING, Any, cast

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable

from nulz_sm2.can_bus import Sm2CanBus, _convert_can_filters
from nulz_sm2.cli import main as cli_main
from nulz_sm2.config import (
    SHORT_TO_GROUND,
    VOLTAGE_OFF,
    CanFilterType,
    CanPinMux,
    GlobalFlags,
)
from nulz_sm2.device import Sm2Device
from nulz_sm2.errors import (
    Sm2DisconnectedError,
    Sm2InvalidParameterError,
    Sm2ProtocolError,
    Sm2TimeoutError,
    SmStatus,
)
from nulz_sm2.kline import (
    FastInitTimings,
    append_kline_checksum,
    encode_suart_tx_words,
)
from nulz_sm2.protocol import (
    CAN_ID_STATUS_EVENT_FLAG,
    AsyncEventType,
    CanStatusEventType,
    DeviceHardwareType,
    FifoClearMask,
    FifoStatus,
    FiveBaudFlags,
    Opcode,
    Sm2CanFrame,
    SuartWordFlag,
    decode_can_frame_records,
    decode_packet_header,
    encode_can_frame_record,
    encode_fifo_status,
    encode_packet,
)
from nulz_sm2.transport import DEFAULT_EP_OUT, Sm2UsbTransport, _select_usb_device


class MockSm2UsbFirmware:
    """In-memory USB bulk-pipe emulator of a Scanmatik 2 Pro adapter."""

    def __init__(
        self,
        *,
        vbatt_mv: int = 12850,
        chunk_size: int = 64,
        serial_number: int = 100234,
    ) -> None:
        self.vbatt_mv = vbatt_mv
        self.serial_number = serial_number
        self.vprog_mv = 0
        self.vprog_pin_mask = 0
        self.vgnd_pin_mask = 0
        self.chunk_size = chunk_size
        self.pending_reads: deque[bytes] = deque()
        self.async_queue: deque[bytes] = deque()
        self.can_rx_queues: tuple[deque[Sm2CanFrame], deque[Sm2CanFrame], deque[Sm2CanFrame]] = (
            deque(),
            deque(),
            deque(),
        )
        self.suart_rx_queue: deque[int] = deque()
        self.last_config_50: bytes = b""
        self.last_config_51: bytes = b""
        self.last_config_52: bytes = b""
        self.sent_can_frames: list[tuple[int, Sm2CanFrame]] = []
        self.sent_suart_bytes: bytearray = bytearray()
        self.cleared_masks: list[int] = []
        self.isotp_0b_handler: Callable[[bytes], bytes] | None = None
        self.kline_five_baud_reply: bytes = struct.pack("<IBBB", 10400, 0x08, 0x08, 1) + b"\xcc"
        self.kline_fast_init_reply: bytes = append_kline_checksum(b"\x83\xf1\x10\xc1\xef\x8f")
        self.halt_clears = 0
        self.drop_next_writes = 0
        self.seen_opcodes: list[int] = []
        self.can0_tx_free_override: int | None = None
        self.suart_tx_free_override: int | None = None
        self.can_shuttle_calls = 0
        self.suart_shuttle_calls = 0

    def clear_halt(self, _ep: int) -> None:
        self.halt_clears += 1

    def _enqueue_reply(self, status: int, payload: bytes = b"") -> None:
        frame = encode_packet(status, payload)
        if len(frame) <= self.chunk_size:
            self.pending_reads.append(frame)
        else:
            self.pending_reads.append(frame[: self.chunk_size])
            self.pending_reads.append(frame[self.chunk_size :])

    def _fifo_status(self) -> FifoStatus:
        return FifoStatus(
            can0_tx_free=(
                self.can0_tx_free_override if self.can0_tx_free_override is not None else 128
            ),
            can0_rx_queued=len(self.can_rx_queues[0]),
            can1_tx_free=128,
            can1_rx_queued=len(self.can_rx_queues[1]),
            can2_tx_free=128,
            can2_rx_queued=len(self.can_rx_queues[2]),
            suart_tx_free=(
                self.suart_tx_free_override if self.suart_tx_free_override is not None else 512
            ),
            suart_rx_queued=len(self.suart_rx_queue),
        )

    def _cmd_set_config_0(self, payload: bytes) -> tuple[int, bytes]:
        self.last_config_50 = payload
        self.vprog_mv, self.vprog_pin_mask, self.vgnd_pin_mask = struct.unpack_from(
            "<HHH", payload, 0x09
        )
        return SmStatus.SUCCESS, b""

    def _cmd_set_config_1(self, payload: bytes) -> tuple[int, bytes]:
        self.last_config_51 = payload
        return SmStatus.SUCCESS, b""

    def _cmd_set_config_2(self, payload: bytes) -> tuple[int, bytes]:
        self.last_config_52 = payload
        return SmStatus.SUCCESS, encode_fifo_status(self._fifo_status())

    def _cmd_clear_fifo(self, payload: bytes) -> tuple[int, bytes]:
        mask = struct.unpack_from("<H", payload, 0)[0]
        self.cleared_masks.append(mask)
        if mask & FifoClearMask.CAN0_RX:
            self.can_rx_queues[0].clear()
        if mask & FifoClearMask.CAN1_RX:
            self.can_rx_queues[1].clear()
        if mask & FifoClearMask.CAN2_RX:
            self.can_rx_queues[2].clear()
        if mask & FifoClearMask.SUART_RX:
            self.suart_rx_queue.clear()
        st = self._fifo_status()
        # Physical SM2 Pro firmware (app_version 0x1070) returns 4 bytes (can0_tx_free, rx_queued)
        return SmStatus.SUCCESS, struct.pack("<HH", st.can0_tx_free, st.can0_rx_queued)

    def _cmd_can_shuttle(self, payload: bytes) -> tuple[int, bytes]:
        self.can_shuttle_calls += 1
        bus_idx, max_rx = struct.unpack_from("<BH", payload, 0)
        tx_frames = decode_can_frame_records(payload, offset=3, default_bus_idx=bus_idx)
        for frame in tx_frames:
            self.sent_can_frames.append((bus_idx, frame))
        out = bytearray(encode_fifo_status(self._fifo_status()))
        q = self.can_rx_queues[bus_idx]
        count = 0
        while q and count < max_rx:
            item = q.popleft()
            rec = encode_can_frame_record(item)
            if item.is_status_event:
                w0, wire_id = struct.unpack_from("<II", rec, 0)
                rec = struct.pack("<II", w0, wire_id | CAN_ID_STATUS_EVENT_FLAG) + rec[8:]
            out.extend(rec)
            count += 1
        return SmStatus.SUCCESS, bytes(out)

    def _cmd_suart_shuttle(self, payload: bytes) -> tuple[int, bytes]:
        self.suart_shuttle_calls += 1
        _flg, _res, max_rx = struct.unpack_from("<BBH", payload, 0)
        tx_count = (len(payload) - 4) // 2
        if tx_count:
            words = struct.unpack_from(f"<{tx_count}H", payload, 4)
            for w in words:
                if w & SuartWordFlag.DATA_BYTE:
                    self.sent_suart_bytes.append(w & 0xFF)
        rx_words: list[int] = []
        while self.suart_rx_queue and len(rx_words) < max_rx:
            rx_words.append(self.suart_rx_queue.popleft())
        out = bytearray(encode_fifo_status(self._fifo_status()))
        if rx_words:
            out.extend(struct.pack(f"<{len(rx_words)}H", *rx_words))
        return SmStatus.SUCCESS, bytes(out)

    def _cmd_isotp_exchange(self, payload: bytes) -> tuple[int, bytes]:
        if self.isotp_0b_handler is None:
            return SmStatus.NO_RESPONSE, b""
        return SmStatus.SUCCESS, self.isotp_0b_handler(payload)

    def _handle_command(self, op: int, payload: bytes) -> tuple[int, bytes]:
        handlers: dict[int, Callable[[bytes], tuple[int, bytes]]] = {
            Opcode.ECHO: lambda p: (SmStatus.SUCCESS, p),
            Opcode.GET_DEVICE_INFO: lambda _p: (
                SmStatus.SUCCESS,
                struct.pack("<IIIIBB", self.serial_number, 42, 0x0100, 0x1070, 2, 0),
            ),
            Opcode.INIT_APP: lambda _p: (SmStatus.SUCCESS, b""),
            Opcode.READ_VOLTAGES: lambda _p: (
                SmStatus.SUCCESS,
                struct.pack("<HH", self.vbatt_mv, self.vprog_mv if self.vprog_pin_mask else 0),
            ),
            Opcode.SET_CONFIG_0: self._cmd_set_config_0,
            Opcode.SET_CONFIG_1: self._cmd_set_config_1,
            Opcode.SET_CONFIG_2: self._cmd_set_config_2,
            Opcode.CLEAR_FIFO_V2: self._cmd_clear_fifo,
            Opcode.CAN_SHUTTLE: self._cmd_can_shuttle,
            Opcode.ISOTP_EXCHANGE: self._cmd_isotp_exchange,
            Opcode.SUART_SHUTTLE: self._cmd_suart_shuttle,
            Opcode.KLINE_FIVE_BAUD_INIT: lambda _p: (SmStatus.SUCCESS, self.kline_five_baud_reply),
            Opcode.FAST_INIT: lambda _p: (SmStatus.SUCCESS, self.kline_fast_init_reply),
            Opcode.FAST_INIT_TIMED: lambda _p: (SmStatus.SUCCESS, self.kline_fast_init_reply),
        }
        handler = handlers.get(op)
        if handler is None:
            return SmStatus.UNSUPPORTED, b""
        return handler(payload)

    def write(self, endpoint: int, data: bytes, timeout: int | None = None) -> int:
        _ = (endpoint, timeout)
        if self.drop_next_writes > 0:
            self.drop_next_writes -= 1
            return len(data)
        op, length = decode_packet_header(data[:4])
        self.seen_opcodes.append(op)
        payload = bytes(data[4 : 4 + length])
        if op == Opcode.ASYNC_POLL:
            ev = self.async_queue.popleft() if self.async_queue else b""
            self._enqueue_reply(Opcode.ASYNC_EVENT, ev)
            return len(data)
        if op == Opcode.ASYNC_CONTINUE:
            return len(data)

        while self.async_queue:
            self._enqueue_reply(Opcode.ASYNC_EVENT, self.async_queue.popleft())
        status, resp_payload = self._handle_command(op, payload)
        self._enqueue_reply(status, resp_payload)
        return len(data)

    def read(self, endpoint: int, size_or_buffer: int, timeout: int | None = None) -> bytes:
        _ = (endpoint, timeout)
        if not self.pending_reads:
            raise TimeoutError("mock USB bulk IN timed out")
        chunk = self.pending_reads.popleft()
        if len(chunk) > size_or_buffer:
            self.pending_reads.appendleft(chunk[size_or_buffer:])
            return chunk[:size_or_buffer]
        return chunk


def _make_device(fw: MockSm2UsbFirmware) -> Sm2Device:
    t = [0.0]

    def _clock() -> float:
        t[0] += 0.005
        return t[0]

    transport = Sm2UsbTransport(fw, clock=_clock, sleep=lambda _s: None)
    return Sm2Device(transport, clock=_clock, sleep=lambda _s: None)


class TestTransportAndDevice:
    def test_sync_ping_recovery_and_chunked_echo(self):
        fw = MockSm2UsbFirmware()
        fw.drop_next_writes = 1
        transport = Sm2UsbTransport(fw, sleep=lambda _s: None)
        assert transport.sync_on_open(retries=3, retry_delay_s=0.0)
        assert fw.halt_clears == 2  # both EP_OUT and EP_IN cleared

        big = bytes(i & 0xFF for i in range(200))
        assert transport.ping(big)

    def test_async_0xfe_interleaving_and_0xfd_polling(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        # USB SM2 Pro default: no async push bit set in 0x50, Bulk OUT EP is 0x02
        assert DEFAULT_EP_OUT == 0x02
        assert fw.last_config_50[0x01] == 0x00

        async_frame = Sm2CanFrame(arbitration_id=0x321, data=b"\xde\xad\xbe\xef", bus_idx=1)
        rec = encode_can_frame_record(async_frame, include_bus_idx=True)
        fw.async_queue.append(struct.pack("<BBH", AsyncEventType.CAN_RX, 0, len(rec)) + rec)

        vbatt = dev.read_vbatt()
        assert vbatt == pytest.approx(12.85)
        # Over USB, 0xFE must be consumed directly without sending 0xFC
        assert Opcode.ASYNC_CONTINUE not in fw.seen_opcodes
        drained = dev.transport.drain_can_rx(1)
        assert len(drained) == 1
        assert drained[0].arbitration_id == 0x321
        assert drained[0].data == b"\xde\xad\xbe\xef"

        suart_tlv = struct.pack("<BBH", AsyncEventType.SUART_RX, 0, 4) + struct.pack(
            "<2H", 0x8011, 0x1000
        )
        fw.async_queue.append(suart_tlv)
        ev = dev.transport.poll_async_events()
        assert ev.suart_words == [0x8011, 0x1000]

    def test_device_info_vbatt_and_programming_voltage(self):
        fw = MockSm2UsbFirmware(vbatt_mv=13420)
        with _make_device(fw) as dev:
            assert dev.device_info is not None
            assert dev.device_info.hw_type == DeviceHardwareType.SM2_PRO
            assert dev.read_vbatt() == pytest.approx(13.42)
            assert dev.read_prog_voltage() == pytest.approx(0.0)

            dev.set_programming_voltage(pin=0, voltage_mv=16500)
            assert fw.vprog_mv == 16500
            assert fw.vprog_pin_mask == (1 << 0)
            assert dev.read_prog_voltage() == pytest.approx(16.5)

            dev.set_programming_voltage(pin=12, voltage_mv=SHORT_TO_GROUND)
            assert fw.vgnd_pin_mask == (1 << 12)

            dev.set_programming_voltage(pin=0, voltage_mv=VOLTAGE_OFF)
            assert fw.vprog_mv == 0
            assert fw.vprog_pin_mask == 0
            assert dev.read_prog_voltage() == pytest.approx(0.0)

            with pytest.raises(Sm2InvalidParameterError):
                dev.set_programming_voltage(pin=7, voltage_mv=12000)
        assert fw.vgnd_pin_mask == 0

    def test_transport_deadline_on_async_flood_and_partial_bus_address_rejected(self):
        fw = MockSm2UsbFirmware()
        t = [0.0]

        def _clock() -> float:
            t[0] += 0.1
            return t[0]

        transport = Sm2UsbTransport(fw, clock=_clock, sleep=lambda _s: None)
        # Queue more 0xFE packets than fit within timeout_s=0.25 -> must raise Sm2TimeoutError
        rec = encode_can_frame_record(Sm2CanFrame(0x123, b"\x01"), include_bus_idx=True)
        tlv = struct.pack("<BBH", AsyncEventType.CAN_RX, 0, len(rec)) + rec
        for _ in range(10):
            fw.async_queue.append(tlv)
        with pytest.raises(Sm2TimeoutError):
            transport.transact(Opcode.READ_VOLTAGES, timeout_s=0.25)

        with pytest.raises(Sm2InvalidParameterError, match="bus and address"):
            _select_usb_device([], index=0, serial=None, bus=1, address=None)
        with pytest.raises(Sm2InvalidParameterError, match="bus and address"):
            _select_usb_device([], index=0, serial=None, bus=None, address=5)
        with pytest.raises(Sm2InvalidParameterError, match="reserved opcode"):
            transport.transact(Opcode.ASYNC_CONTINUE)

    def test_can_shuttle_preserves_async_rx_on_error(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        rec = encode_can_frame_record(
            Sm2CanFrame(0x456, b"\xaa\xbb", bus_idx=0), include_bus_idx=True
        )
        fw.async_queue.append(struct.pack("<BBH", AsyncEventType.CAN_RX, 0, len(rec)) + rec)
        dev.read_vbatt()  # ingests 0xFE into transport async queue

        fw.drop_next_writes = 1
        with pytest.raises(Sm2TimeoutError):
            dev.can_shuttle(0, (), timeout_s=0.1)

        # Buffered frame must still be delivered on the next successful shuttle
        _st, frames = dev.can_shuttle(0, (), timeout_s=0.5)
        assert len(frames) == 1
        assert frames[0].arbitration_id == 0x456

    def test_open_by_serial_falls_back_to_0x83_when_usb_serial_absent(self, monkeypatch):
        dev_a = MockSm2UsbFirmware(serial_number=111111)
        dev_b = MockSm2UsbFirmware(serial_number=222222)
        closed_devs: list[int] = []

        monkeypatch.setattr("nulz_sm2.transport.find_sm2_usb_devices", lambda **_kw: [dev_a, dev_b])
        monkeypatch.setattr("nulz_sm2.transport._claim_usb_device", lambda _d: (0, 0x02, 0x81, 64))
        monkeypatch.setattr("usb.util.release_interface", lambda _d, _i: None)
        monkeypatch.setattr(
            "usb.util.dispose_resources", lambda d: closed_devs.append(d.serial_number)
        )

        tr = Sm2UsbTransport.open(serial="222222", ping_retries=1)
        assert tr._dev is dev_b
        assert closed_devs == [111111]
        tr.close()
        assert closed_devs == [111111, 222222]


class TestCanAndHardwareIsoTp:
    def test_can_bus_multiplexer_and_python_can_api(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        bus = Sm2CanBus(
            channel=0,
            bitrate=250_000,
            pins=(3, 11),
            can_filters=[{"can_id": 0x7E8, "can_mask": 0x7FF, "extended": False}],
            device=dev,
        )
        assert bus.bus_idx == 1
        en, mode, mux, _flg, br, _fd, nf = struct.unpack_from("<BBBBIIB", fw.last_config_51, 0)
        assert (en, mode, mux, br, nf) == (1, 2, int(CanPinMux.PINS_3_11), 250_000, 1)

        fw.can_rx_queues[1].append(
            Sm2CanFrame(arbitration_id=0x7E8, data=b"\x01\x02\x03", bus_idx=1)
        )
        bus.send(Sm2CanFrame(arbitration_id=0x7E0, data=b"\xaa\xbb"))
        assert fw.sent_can_frames[-1][0] == 1
        assert fw.sent_can_frames[-1][1].arbitration_id == 0x7E0

        rx = bus.recv(timeout=0.1)
        assert rx is not None
        assert rx.arbitration_id == 0x7E8
        assert bytes(rx.data) == b"\x01\x02\x03"
        assert bus.read_vbatt() == pytest.approx(12.85)
        bus.shutdown()

    def test_isotp_j2534_hw_fc_multiframe_and_nrc78(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        ch = dev.open_isotp(
            tx_id=0x7E0, rx_id=0x7E8, bitrate=500_000, pins=(6, 14), mode="j2534_hw_fc"
        )

        ftype = fw.last_config_50[0x130 + 0x0A]
        assert ftype == CanFilterType.FLOW_CONTROL

        payload = bytes(range(0x50, 0x60))
        fw.can_rx_queues[0].append(Sm2CanFrame(0x7E8, b"\x03\x7f\x21\x78\x00\x00\x00\x00"))
        fw.can_rx_queues[0].append(Sm2CanFrame(0x7E8, bytes([0x10, len(payload)]) + payload[:6]))
        fw.can_rx_queues[0].append(Sm2CanFrame(0x7E8, bytes([0x21]) + payload[6:13]))
        fw.can_rx_queues[0].append(
            Sm2CanFrame(0x7E8, bytes([0x22]) + payload[13:] + b"\x00\x00\x00\x00")
        )

        req_pdu = b"\x21" + bytes(range(11))
        resp = ch.request(req_pdu, timeout_s=1.0)
        assert resp == payload
        assert len(fw.sent_can_frames) == 2
        assert fw.sent_can_frames[0][1].data[0:2] == bytes([0x10, 12])
        assert fw.sent_can_frames[1][1].data[0] == 0x21

    def test_isotp_extended_addressing_and_sniff(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        ch = dev.open_isotp(
            tx_id=0x7E0,
            rx_id=0x7E8,
            ext_addr=(0xF1, 0x10),
            extra_pass_ids=(0x180,),
            mode="j2534_hw_fc",
        )
        fw.can_rx_queues[0].append(Sm2CanFrame(0x180, b"\x11\x22\x33\x44"))
        fw.can_rx_queues[0].append(Sm2CanFrame(0x7E8, b"\xf1\x03\x61\x10\x99\x00\x00\x00"))

        assert ch.sniff_can_frame(0x180, timeout_s=0.1) == b"\x11\x22\x33\x44"
        assert ch.request(b"\x21\x10", timeout_s=0.5) == b"\x61\x10\x99"
        assert fw.sent_can_frames[0][1].data[:4] == b"\x10\x02\x21\x10"
        assert fw.sent_can_frames[0][1].ext_addr_flag

    def test_isotp_sync_0x0b_mode(self, monkeypatch):
        fw = MockSm2UsbFirmware()

        def _handle_0b(req: bytes) -> bytes:
            assert req[15:] == b"\x21\x10"
            return struct.pack("<IB", 0x7E8, 0) + b"\x61\x10\x4a\x4b\x30\x38\x41"

        fw.isotp_0b_handler = _handle_0b
        dev = _make_device(fw)
        with pytest.raises(Sm2InvalidParameterError, match="CAN0"):
            dev.open_isotp(tx_id=0x7E0, rx_id=0x7E8, pins=(3, 11), mode="sync_0b")
        with pytest.raises(Sm2InvalidParameterError, match="invalid ISO-TP mode"):
            dev.open_isotp(tx_id=0x7E0, rx_id=0x7E8, mode=cast("Any", "bogus"))
        with pytest.raises(Sm2InvalidParameterError, match="11-bit CAN ID"):
            dev.open_isotp(tx_id=0x800, rx_id=0x7E8, mode="sync_0b")

        ch = dev.open_isotp(tx_id=0x7E0, rx_id=0x7E8, n_cr_ms=3000, mode="sync_0b")
        with pytest.raises(Sm2InvalidParameterError, match=r"1\.\.4095"):
            ch.send_pdu(b"")
        seen_timeouts: list[float] = []
        orig_transact = dev.transport.transact

        def _spy_transact(opcode: int, payload: bytes = b"", *, timeout_s: float = 2.0) -> bytes:
            if opcode == Opcode.ISOTP_EXCHANGE:
                seen_timeouts.append(timeout_s)
            return orig_transact(opcode, payload, timeout_s=timeout_s)

        monkeypatch.setattr(dev.transport, "transact", _spy_transact)
        assert ch.request(b"\x21\x10", timeout_s=1.0) == b"\x61\x10JK08A"
        assert seen_timeouts == [pytest.approx(3.5)]

    def test_isotp_can_fd_sf_and_32bit_ff_rx(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        ch = dev.open_isotp(tx_id=0x7E0, rx_id=0x7E8, mode="j2534_hw_fc")

        # ISO 15765-2:2016 CAN-FD SF (dlc=16, payload length 11)
        fd_pdu = bytes(range(0x61, 0x6C))
        fd_sf = bytes([0x00, len(fd_pdu)]) + fd_pdu + b"\x00\x00\x00"
        fw.can_rx_queues[0].append(Sm2CanFrame(0x7E8, fd_sf, is_fd=True, bitrate_switch=True))
        assert ch.recv_pdu(timeout_s=0.5) == fd_pdu

    def test_can_termination_empty_filters_and_status_event_filtering(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        # Empty can_filters=[] must behave like None (pass-all std + ext = 2 filters)
        bus = Sm2CanBus(
            channel=0,
            bitrate=500_000,
            pins=(6, 14),
            termination_120_ohm=True,
            can_filters=[],
            device=dev,
        )
        assert fw.last_config_50[0x01] & GlobalFlags.CAN_6_14_TERMINATION
        nf0 = fw.last_config_50[0x78 + 0x0C]
        assert nf0 == 2

        # Adapter status event frame (wire_id bit 29) must not leak through Sm2CanBus.recv()
        fw.can_rx_queues[0].append(
            Sm2CanFrame(
                arbitration_id=0x7E0,
                data=bytes([0x00, int(CanStatusEventType.ISOTP_TX_DONE)]),
                is_status_event=True,
            )
        )
        fw.can_rx_queues[0].append(Sm2CanFrame(arbitration_id=0x123, data=b"\xca\xfe"))
        msg = bus.recv(timeout=0.1)
        assert msg is not None
        assert msg.arbitration_id == 0x123
        assert bytes(msg.data) == b"\xca\xfe"

        dev.set_can_termination(enabled=False)
        assert not (fw.last_config_50[0x01] & GlobalFlags.CAN_6_14_TERMINATION)
        bus.shutdown()

    def test_can_bus_single_init_filter_semantics_own_messages_and_cleanup(self, monkeypatch):
        # Filter without "extended" matches both 11-bit and 29-bit, and pattern is masked
        hw_filters, hw_filtered = _convert_can_filters([{"can_id": 0x7E8, "can_mask": 0x7F0}])
        assert hw_filtered
        assert hw_filters is not None
        assert len(hw_filters) == 2
        assert (hw_filters[0].is_extended_id, hw_filters[0].pattern_id) == (False, 0x7E0)
        assert (hw_filters[1].is_extended_id, hw_filters[1].pattern_id) == (True, 0x7E0)

        # >64 filters falls back to software filtering
        many = [{"can_id": i, "can_mask": 0x7FF, "extended": False} for i in range(65)]
        assert _convert_can_filters(many) == (None, False)

        # Opening Sm2CanBus commits config exactly once (even when python-can BusABC is active)
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        before_cfg = fw.seen_opcodes.count(Opcode.SET_CONFIG_0)
        bus = Sm2CanBus(
            channel=0,
            bitrate=500_000,
            pins=(6, 14),
            receive_own_messages=True,
            device=dev,
            wall_clock=lambda: 1234.5,
        )
        assert fw.seen_opcodes.count(Opcode.SET_CONFIG_0) == before_cfg + 1

        bus.send(Sm2CanFrame(arbitration_id=0x111, data=b"\x01\x02"))
        own = bus.recv(timeout=0.1)
        assert own is not None
        assert own.arbitration_id == 0x111
        if isinstance(own, Sm2CanFrame):
            assert own.timestamp_s == pytest.approx(1234.5)
        else:
            assert not getattr(own, "is_rx", True)
            assert getattr(own, "timestamp", 0.0) == pytest.approx(1234.5)
        bus.shutdown()

        # If Sm2CanBus opens a device itself and configure_can fails, it must close the device
        closed = []
        fw2 = MockSm2UsbFirmware()
        owned_dev = _make_device(fw2)
        orig_close = owned_dev.close

        def _track_close() -> None:
            closed.append(True)
            orig_close()

        monkeypatch.setattr(owned_dev, "close", _track_close)
        monkeypatch.setattr(Sm2Device, "open", classmethod(lambda _cls, **_kw: owned_dev))
        with pytest.raises(Sm2InvalidParameterError):
            Sm2CanBus(channel=0, bitrate=100, pins=(6, 14))
        assert closed == [True]

    def test_can_bus_numeric_serial_channel_and_termination_reset_on_shutdown(self, monkeypatch):
        opened_kwargs: list[dict[str, object]] = []
        fw = MockSm2UsbFirmware()
        owned_dev = _make_device(fw)

        def _fake_open(_cls, **kw: object) -> Sm2Device:
            opened_kwargs.append(kw)
            return owned_dev

        monkeypatch.setattr(Sm2Device, "open", classmethod(_fake_open))

        # Numeric SM2 Pro serial string (e.g. "168892296") must route to serial=, not index=
        bus = Sm2CanBus(
            channel="168892296", bitrate=500_000, pins=(6, 14), termination_120_ohm=True
        )
        assert opened_kwargs == [{"serial": "168892296"}]
        assert fw.last_config_50[0x01] & GlobalFlags.CAN_6_14_TERMINATION

        # Owned Sm2CanBus.shutdown() must reset termination in a single 0x50..0x52 commit
        cfg_before = fw.seen_opcodes.count(Opcode.SET_CONFIG_0)
        bus.shutdown()
        assert fw.seen_opcodes.count(Opcode.SET_CONFIG_0) == cfg_before + 1
        assert fw.last_config_50[0x01] == 0x00
        with pytest.raises(Sm2DisconnectedError):
            bus.send(Sm2CanFrame(0x123, b"\x01"))

        # Short numeric channel strings like "0" still select USB device index 0;
        # large integer channel values (python-can converts numeric strings to int) route to serial=
        fw2 = MockSm2UsbFirmware()
        owned_dev2 = _make_device(fw2)
        monkeypatch.setattr(
            Sm2Device,
            "open",
            classmethod(lambda _cls, **kw: (opened_kwargs.append(kw), owned_dev2)[1]),
        )
        bus2 = Sm2CanBus(channel="0", bitrate=500_000, pins=(6, 14))
        assert opened_kwargs[-1] == {"index": 0}
        bus2.shutdown()

        fw3 = MockSm2UsbFirmware()
        owned_dev3 = _make_device(fw3)
        monkeypatch.setattr(
            Sm2Device,
            "open",
            classmethod(lambda _cls, **kw: (opened_kwargs.append(kw), owned_dev3)[1]),
        )
        bus3 = Sm2CanBus(channel=168892296, bitrate=500_000, pins=(6, 14))
        assert opened_kwargs[-1] == {"serial": "168892296"}
        bus3.shutdown()

    def test_isotp_ncr_propagation_ff_bounds_interruption_and_ext_status(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        ch = dev.open_isotp(
            tx_id=0x7E0,
            rx_id=0x7E8,
            ext_addr=(0xF1, 0x10),
            n_cr_ms=2500,
            mode="j2534_hw_fc",
        )
        assert ch.n_cr_timeout_s == pytest.approx(2.5)

        # Unrelated rx_id with same ext_addr[0]=0xF1 must NOT trigger RX abort on 0x7E8
        fw.can_rx_queues[0].append(
            Sm2CanFrame(
                arbitration_id=0x7E9,
                data=bytes([0xF1, int(CanStatusEventType.ISOTP_RX_ERROR)]),
                is_status_event=True,
            )
        )
        # Unrelated tx_ext_addr on same tx_id must NOT trigger TX abort
        fw.can_rx_queues[0].append(
            Sm2CanFrame(
                arbitration_id=0x7E0,
                data=bytes([0x22, int(CanStatusEventType.ISOTP_TX_ERROR)]),
                is_status_event=True,
            )
        )
        # Unexpected SF arriving mid-multiframe aborts the stale FF and returns the new SF
        fw.can_rx_queues[0].append(Sm2CanFrame(0x7E8, b"\xf1\x10\x0e\x01\x02\x03\x04\x05"))
        fw.can_rx_queues[0].append(Sm2CanFrame(0x7E8, b"\xf1\x03\x7f\x21\x12\x00\x00\x00"))
        assert ch.recv_pdu(timeout_s=0.5) == b"\x7f\x21\x12"

        # Classic FF with total_len=7 (fits in SF when ea_off=0) must be rejected
        ch_std = dev.open_isotp(tx_id=0x7E0, rx_id=0x7E8, mode="j2534_hw_fc")
        fw.can_rx_queues[0].append(Sm2CanFrame(0x7E8, b"\x10\x07\x01\x02\x03\x04\x05\x06"))
        with pytest.raises(Sm2ProtocolError, match="invalid ISO-TP FF length"):
            ch_std.recv_pdu(timeout_s=0.5)

    def test_isotp_tx_fifo_backpressure_and_status_errors(self):
        fw = MockSm2UsbFirmware()
        fw.can0_tx_free_override = 2  # only 2 blocks per shuttle
        dev = _make_device(fw)
        ch = dev.open_isotp(tx_id=0x7E0, rx_id=0x7E8, mode="j2534_hw_fc")

        # 28-byte PDU -> 1 FF + 4 CF = 5 classic CAN frames -> requires 3 shuttles (2 + 2 + 1)
        ch.send_pdu(bytes(range(28)), timeout_s=1.0)
        assert len(fw.sent_can_frames) == 5
        assert fw.can_shuttle_calls == 3

        # Adapter ISOTP_TX_ERROR status event aborts immediately
        fw.can_rx_queues[0].append(
            Sm2CanFrame(
                arbitration_id=0x7E0,
                data=bytes([0x00, int(CanStatusEventType.ISOTP_TX_ERROR)]),
                is_status_event=True,
            )
        )
        with pytest.raises(Sm2ProtocolError, match="ISO-TP TX abort"):
            ch.send_pdu(b"\x21\x10", timeout_s=1.0)

        # Adapter ISOTP_RX_ERROR status event raises Sm2TimeoutError immediately
        fw.can_rx_queues[0].append(
            Sm2CanFrame(
                arbitration_id=0x7E8,
                data=bytes([0x00, int(CanStatusEventType.ISOTP_RX_ERROR)]),
                is_status_event=True,
            )
        )
        with pytest.raises(Sm2TimeoutError, match="ISO-TP RX abort"):
            ch.recv_pdu(timeout_s=1.0)


class TestCli:
    def test_cli_info_and_vbatt(self, monkeypatch, capsys):
        fw = MockSm2UsbFirmware(vbatt_mv=12345)
        monkeypatch.setattr(Sm2Device, "open", classmethod(lambda _cls, **_kw: _make_device(fw)))

        assert cli_main(["info"]) == 0
        out = capsys.readouterr().out
        assert "SM2_PRO" in out
        assert "12.345 V" in out

        assert cli_main(["vbatt"]) == 0
        out = capsys.readouterr().out
        assert "VBATT=12.345V" in out


class TestKLine:
    def test_kline_five_baud_fast_init_and_suart_request(self):
        fw = MockSm2UsbFirmware()
        dev = _make_device(fw)
        kline = dev.configure_kline(
            baudrate=10400,
            k_pin=7,
            l_pin=15,
            p1_max_ms=20,
            p3_min_ms=55,
            p4_min_ms=5,
        )
        en, baud, txp, rxp, lp = struct.unpack_from("<BIBBB", fw.last_config_50, 0x11)
        assert (en, baud, txp, rxp, lp) == (1, 10400, 7, 7, 15)

        res5 = kline.five_baud_init(0x33, flags=FiveBaudFlags.ISO9141 | FiveBaudFlags.AUTO_BAUD)
        assert res5.keywords == b"\x08\x08"
        assert res5.detected_baudrate == 10400

        fast_resp = kline.fast_init(b"\x81\x10\xf1\x81", timings=FastInitTimings(300, 25, 50))
        assert fast_resp == b"\x83\xf1\x10\xc1\xef\x8f"

        ecu_resp = append_kline_checksum(b"\x83\xf1\x10\x5a\x01")
        fw.suart_rx_queue.extend(
            [*encode_suart_tx_words(ecu_resp), int(SuartWordFlag.INTER_MSG_GAP)]
        )

        resp = kline.request(b"\x82\x10\xf1\x1a\x80", timeout_s=0.5)
        assert resp == b"\x83\xf1\x10\x5a\x01"
        assert bytes(fw.sent_suart_bytes) == append_kline_checksum(b"\x82\x10\xf1\x1a\x80")

        with pytest.raises(Sm2TimeoutError):
            kline.recv(timeout_s=0.01, poll_interval_s=0.0)

    def test_kline_backpressure_validation_and_usb_timeout_floor(self, monkeypatch):
        fw = MockSm2UsbFirmware()
        fw.suart_tx_free_override = 4  # force multi-shuttle TX chunking
        dev = _make_device(fw)
        with pytest.raises(Sm2InvalidParameterError, match="parity"):
            dev.configure_kline(parity=cast("Any", "mark"))

        kline = dev.configure_kline(baudrate=10400, k_pin=7, l_pin=15)
        with pytest.raises(Sm2InvalidParameterError, match="empty"):
            kline.send(b"")

        # 9-byte payload + 1-byte checksum = 10 words -> 3 shuttles (4 + 4 + 2)
        payload = bytes(range(1, 10))
        kline.send(payload, timeout_s=1.0)
        assert bytes(fw.sent_suart_bytes) == append_kline_checksum(payload)
        assert fw.suart_shuttle_calls == 3

        # Tight logical recv timeout (0.01s) must keep USB Bulk IN timeout >= 0.5s
        usb_timeouts: list[float] = []
        orig_transact = dev.transport.transact

        def _spy_transact(opcode: int, data: bytes = b"", *, timeout_s: float = 2.0) -> bytes:
            if opcode == Opcode.SUART_SHUTTLE:
                usb_timeouts.append(timeout_s)
            return orig_transact(opcode, data, timeout_s=timeout_s)

        monkeypatch.setattr(dev.transport, "transact", _spy_transact)
        with pytest.raises(Sm2TimeoutError):
            kline.recv(timeout_s=0.01, poll_interval_s=0.0)
        assert usb_timeouts
        assert all(t >= 0.5 for t in usb_timeouts)
