"""High-level direct Python API for Scanmatik 2 / 2 Pro (SM2 Pro)."""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import struct
import threading
import time
import weakref
from typing import TYPE_CHECKING, Literal, Self

from nulz_sm2.channels import Sm2IsoTpChannel, Sm2KLineChannel
from nulz_sm2.config import (
    VOLTAGE_OFF,
    AdapterConfig,
    CanBusConfig,
    CanFilter,
    CanFilterType,
    CanPeriodicMessage,
    CanPinMux,
    GlobalFlags,
    SuartConfig,
    SuartFlags,
    SuartMode,
    encode_config_packets,
    resolve_can_pin_mux,
)
from nulz_sm2.errors import (
    Sm2DisconnectedError,
    Sm2Error,
    Sm2InvalidParameterError,
    Sm2StatusError,
    Sm2TimeoutError,
    SmStatus,
)
from nulz_sm2.kline import (
    FastInitTimings,
    FiveBaudResult,
    FiveBaudTimings,
    decode_five_baud_init_response,
    decode_suart_shuttle_response,
    encode_fast_init_request,
    encode_five_baud_init_request,
    encode_suart_shuttle_request,
    verify_and_strip_kline_checksum,
)
from nulz_sm2.protocol import (
    FIFO_STATUS_SIZE,
    MAX_TIMING_MS,
    SM2_USB_PID,
    SM2_USB_VID,
    DeviceInfo,
    FifoClearMask,
    FifoStatus,
    FiveBaudFlags,
    Opcode,
    Sm2CanFrame,
    VoltageReading,
    decode_can_shuttle_response,
    decode_device_info,
    decode_fifo_status,
    decode_isotp_exchange_response,
    decode_voltage_reading,
    encode_can_shuttle_request,
    encode_isotp_exchange_request,
    encode_wire_can_id,
)
from nulz_sm2.stream import (
    DEFAULT_STREAM_IDLE_POLL_S,
    DEFAULT_STREAM_MAX_CONSECUTIVE_TRANSIENT,
    DEFAULT_STREAM_MAX_RX_FRAMES,
    DEFAULT_STREAM_RX_QUEUE_SIZE,
    CanBatchTimestampPacer,
    Sm2CanStream,
    high_res_monotonic_clock,
)
from nulz_sm2.transport import Sm2Transport, Sm2UsbTransport

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

_DEFAULT_FAST_INIT_TIMINGS = FastInitTimings()
_BUILTIN_MONOTONIC = time.monotonic


class Sm2Device:
    """High-level controller for one Scanmatik 2 / 2 Pro adapter."""

    def __init__(
        self,
        transport: Sm2Transport,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        auto_init: bool = True,
    ) -> None:
        self.transport = transport
        effective_clock = high_res_monotonic_clock() if clock is _BUILTIN_MONOTONIC else clock
        self._clock = effective_clock
        self._wall_clock = wall_clock
        self._sleep = sleep
        self._lock = threading.RLock()
        self.config = AdapterConfig()
        self.device_info: DeviceInfo | None = None
        self.last_fifo_status: FifoStatus = FifoStatus()
        self._has_fifo_status = False
        self._can_ts_pacer = CanBatchTimestampPacer(clock=effective_clock, wall_clock=wall_clock)
        self._empty_shuttle_req_cache: dict[tuple[int, int], bytes] = {}
        self._active_streams: weakref.WeakSet[Sm2CanStream] = weakref.WeakSet()
        self._closed = False
        if auto_init:
            self.initialize()

    @property
    def monotonic_clock(self) -> Callable[[], float]:
        """Monotonic clock shared by this device, its USB transport, and CAN streams."""
        return self._clock

    @classmethod
    def open(  # noqa: PLR0913
        cls,
        *,
        index: int = 0,
        serial: str | None = None,
        bus: int | None = None,
        address: int | None = None,
        vid: int = SM2_USB_VID,
        pid: int = SM2_USB_PID,
        auto_init: bool = True,
        clock: Callable[[], float] | None = None,
        wall_clock: Callable[[], float] | None = None,
    ) -> Sm2Device:
        """Open an SM2 / SM2 Pro adapter over native ``libusb``."""
        effective_clock = (
            high_res_monotonic_clock() if (clock is None or clock is _BUILTIN_MONOTONIC) else clock
        )
        effective_wall = time.time if wall_clock is None else wall_clock
        transport = Sm2UsbTransport.open(
            index=index,
            serial=serial,
            bus=bus,
            address=address,
            vid=vid,
            pid=pid,
            clock=effective_clock,
            wall_clock=effective_wall,
        )
        try:
            return cls(
                transport,
                clock=effective_clock,
                wall_clock=effective_wall,
                auto_init=auto_init,
            )
        except BaseException:
            transport.close()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            streams_to_close = list(self._active_streams)
        for stream in streams_to_close:
            with contextlib.suppress(Sm2Error):
                stream.close()
        with self._lock:
            if self._closed:
                return
            self._closed = True
            with contextlib.suppress(Sm2Error):
                if self.config != AdapterConfig():
                    self.config = AdapterConfig()
                    self.commit_config()
            self.transport.close()

    def ping(self, token: bytes | None = None, *, timeout_s: float = 1.0) -> bool:
        return self.transport.ping(token, timeout_s=timeout_s)

    def get_device_info(self, *, timeout_s: float = 2.0) -> DeviceInfo:
        """Query adapter serial number, hardware generation, and firmware versions (``0x83``)."""
        with self._lock:
            resp = self.transport.transact(Opcode.GET_DEVICE_INFO, b"", timeout_s=timeout_s)
            info = decode_device_info(resp)
            self.device_info = info
            return info

    def init_app(self, *, timeout_s: float = 2.0) -> None:
        """Send ``0x88`` to ensure the adapter application firmware is active."""
        with self._lock:
            try:
                self.transport.transact(Opcode.INIT_APP, b"", timeout_s=timeout_s)
            except Sm2StatusError as exc:
                if exc.status_code != SmStatus.INVALID_PARAMETER:
                    raise

    def initialize(self) -> DeviceInfo:
        """Run the SM2 open sequence: ``0x83`` info -> ``0x88`` init -> blank ``0x50..0x52``."""
        with self._lock:
            info = self.get_device_info()
            self.init_app()
            if info.supports_async_events:
                self.config.global_flags |= int(GlobalFlags.ASYNC_EVENTS)
            self.commit_config()
            return info

    def read_voltages(self, *, timeout_s: float = 1.0) -> VoltageReading:
        """Read OBD pin 16 battery voltage and Vprog output voltage via ``0x20``."""
        with self._lock:
            resp = self.transport.transact(Opcode.READ_VOLTAGES, b"", timeout_s=timeout_s)
            return decode_voltage_reading(resp)

    def read_vbatt(self, *, timeout_s: float = 1.0) -> float:
        """Read OBD pin 16 battery voltage in volts (J2534 ``READ_VBATT``)."""
        return self.read_voltages(timeout_s=timeout_s).vbatt_v

    def read_prog_voltage(self, *, timeout_s: float = 1.0) -> float:
        """Read measured Vprog output voltage in volts (J2534 ``READ_PROG_VOLTAGE``)."""
        return self.read_voltages(timeout_s=timeout_s).vprog_v

    def commit_config(
        self, config: AdapterConfig | None = None, *, timeout_s: float = 2.0
    ) -> FifoStatus:
        """Commit ``AdapterConfig`` atomically via ``0x50`` -> ``0x51`` -> ``0x52``."""
        with self._lock:
            target = self.config if config is None else config
            pkt_50, pkt_51, pkt_52 = encode_config_packets(target)
            self.transport.transact(Opcode.SET_CONFIG_0, pkt_50, timeout_s=timeout_s)
            self.transport.transact(Opcode.SET_CONFIG_1, pkt_51, timeout_s=timeout_s)
            resp_52 = self.transport.transact(Opcode.SET_CONFIG_2, pkt_52, timeout_s=timeout_s)
            status = decode_fifo_status(resp_52, 0)
            self.config = target
            self.last_fifo_status = status
            self._has_fifo_status = True
            set_single = getattr(self.transport, "set_can_shuttle_single_read", None)
            if callable(set_single):
                single_ok = (
                    not target.suart.enabled
                    and not bool(target.global_flags & GlobalFlags.ASYNC_EVENTS)
                    and target.j1850_raw == b"\x00" * 45
                )
                set_single(enabled=single_ok)
            return status

    def clear_fifos(
        self, mask: FifoClearMask | int = FifoClearMask.ALL, *, timeout_s: float = 1.0
    ) -> FifoStatus:
        """Clear hardware FIFOs via ``0x53`` (``Clear_FifoV2``) and matching host async queues."""
        mask_val = int(mask) & 0xFFFF
        with self._lock:
            resp = self.transport.transact(
                Opcode.CLEAR_FIFO_V2,
                struct.pack("<H", mask_val),
                timeout_s=timeout_s,
            )
            # SM2 Pro firmware (e.g. app_version 0x1070) returns a compact 4-byte
            # (can0_tx_free, can0_rx_queued) reply for 0x53 rather than a full 20-byte block.
            if len(resp) >= FIFO_STATUS_SIZE:
                status = decode_fifo_status(resp, 0)
                self._has_fifo_status = True
            elif len(resp) >= 4:
                can0_tx_free, can0_rx_queued = struct.unpack_from("<HH", resp, 0)
                status = dataclasses.replace(
                    self.last_fifo_status,
                    can0_tx_free=int(can0_tx_free),
                    can0_rx_queued=int(can0_rx_queued),
                )
                self._has_fifo_status = True
            else:
                status = self.last_fifo_status
            self.last_fifo_status = status
            can_clear: list[int] = []
            if mask_val & FifoClearMask.CAN0_RX:
                can_clear.append(0)
            if mask_val & FifoClearMask.CAN1_RX:
                can_clear.append(1)
            if mask_val & FifoClearMask.CAN2_RX:
                can_clear.append(2)
            self.transport.clear_rx_queues(
                can_buses=tuple(can_clear),
                suart=bool(mask_val & FifoClearMask.SUART_RX),
            )
            for cleared_bus in can_clear:
                self._can_ts_pacer.reset_bus(cleared_bus, preserve_monotonic_floor=True)
            return status

    def set_programming_voltage(
        self, pin: int, voltage_mv: int, *, timeout_s: float = 2.0
    ) -> FifoStatus:
        """Set Vprog (5000..24000 mV), ``SHORT_TO_GROUND``, or ``VOLTAGE_OFF`` on ``pin``."""
        with self._lock:
            candidate = copy.deepcopy(self.config)
            candidate.vprog.apply_j2534(pin, voltage_mv)
            return self.commit_config(candidate, timeout_s=timeout_s)

    def disable_programming_voltage(
        self, pin: int | None = None, *, timeout_s: float = 2.0
    ) -> FifoStatus:
        """Disable Vprog/Vgnd on ``pin`` (or all pins when ``pin is None``)."""
        with self._lock:
            candidate = copy.deepcopy(self.config)
            if pin is None:
                candidate.vprog.vprog_mv = 0
                candidate.vprog.vprog_pin_mask = 0
                candidate.vprog.vgnd_pin_mask = 0
            else:
                candidate.vprog.apply_j2534(pin, VOLTAGE_OFF)
            return self.commit_config(candidate, timeout_s=timeout_s)

    def set_can_termination(self, *, enabled: bool, timeout_s: float = 2.0) -> FifoStatus:
        """Toggle the internal 120-ohm CAN 6/14 termination resistor (``0x50`` flag ``0x04``)."""
        with self._lock:
            candidate = copy.deepcopy(self.config)
            if enabled:
                candidate.global_flags |= int(GlobalFlags.CAN_6_14_TERMINATION)
            else:
                candidate.global_flags &= ~int(GlobalFlags.CAN_6_14_TERMINATION)
            return self.commit_config(candidate, timeout_s=timeout_s)

    def _ensure_no_active_stream_locked(self, bus_idx: int, detail: str) -> None:
        for existing in list(self._active_streams):
            if existing.bus_idx == bus_idx and existing.is_running:
                raise Sm2InvalidParameterError(detail)

    def configure_can(  # noqa: PLR0913
        self,
        *,
        bitrate: int = 500_000,
        pins: tuple[int, int] | CanPinMux = (6, 14),
        bus_idx: int | None = None,
        fd_data_bitrate: int = 0,
        listen_only: bool = False,
        termination_120_ohm: bool | None = None,
        filters: Sequence[CanFilter] | None = None,
        periodic_messages: Sequence[CanPeriodicMessage] = (),
        mode: int = 2,
        tx_timeout_param: int = 10,
        rx_timeout_param: int = 10,
        timeout_s: float = 2.0,
    ) -> int:
        """Enable and configure a CAN / CAN-FD controller with pin multiplexing."""
        resolved_bus, pin_mux = resolve_can_pin_mux(pins, bus_idx=bus_idx)
        effective_filters = (
            list(filters)
            if filters is not None
            else [
                CanFilter.pass_all(is_extended_id=False),
                CanFilter.pass_all(is_extended_id=True),
            ]
        )
        bus_cfg = CanBusConfig(
            enabled=True,
            mode=mode,
            pin_mux=pin_mux,
            listen_only=listen_only,
            bitrate=bitrate,
            fd_data_bitrate=fd_data_bitrate,
            tx_timeout_param=tx_timeout_param,
            rx_timeout_param=rx_timeout_param,
            periodic_messages=list(periodic_messages),
            filters=effective_filters,
        )
        with self._lock:
            self._ensure_no_active_stream_locked(
                resolved_bus,
                f"CAN bus {resolved_bus} has an active Sm2CanStream; close it before reconfiguring",
            )
            candidate = copy.deepcopy(self.config)
            if termination_120_ohm is not None:
                if termination_120_ohm:
                    candidate.global_flags |= int(GlobalFlags.CAN_6_14_TERMINATION)
                else:
                    candidate.global_flags &= ~int(GlobalFlags.CAN_6_14_TERMINATION)
            if resolved_bus == 0:
                candidate.can0 = bus_cfg
            elif resolved_bus == 1:
                candidate.can1 = bus_cfg
            else:
                candidate.can2 = bus_cfg
            self.commit_config(candidate, timeout_s=timeout_s)
            self._can_ts_pacer.reset_bus(resolved_bus, preserve_monotonic_floor=True)
            return resolved_bus

    def disable_can(self, bus_idx: int, *, timeout_s: float = 2.0) -> FifoStatus:
        """Disable CAN controller ``bus_idx``."""
        with self._lock:
            _ = self.config.can_bus(bus_idx)
            streams_to_close = [s for s in self._active_streams if s.bus_idx == bus_idx]
        for stream in streams_to_close:
            with contextlib.suppress(Sm2Error):
                stream.close()
        with self._lock:
            candidate = copy.deepcopy(self.config)
            candidate.can_bus(bus_idx).enabled = False
            candidate.can_bus(bus_idx).filters.clear()
            candidate.can_bus(bus_idx).periodic_messages.clear()
            status = self.commit_config(candidate, timeout_s=timeout_s)
            self._can_ts_pacer.reset_bus(bus_idx, preserve_monotonic_floor=True)
            return status

    def open_can_stream(  # noqa: PLR0913
        self,
        bus_idx: int,
        *,
        max_rx_frames: int = DEFAULT_STREAM_MAX_RX_FRAMES,
        rx_queue_size: int = DEFAULT_STREAM_RX_QUEUE_SIZE,
        idle_poll_interval_s: float = DEFAULT_STREAM_IDLE_POLL_S,
        shuttle_timeout_s: float = 1.0,
        max_consecutive_transient: int = DEFAULT_STREAM_MAX_CONSECUTIVE_TRANSIENT,
        include_status_events: bool = False,
        clock: Callable[[], float] | None = None,
    ) -> Sm2CanStream:
        """Start a dedicated background ``0x1C`` CAN streaming worker for ``bus_idx``."""
        if bus_idx not in (0, 1, 2):
            raise Sm2InvalidParameterError(f"invalid CAN bus index {bus_idx}; expected 0, 1, or 2")
        with self._lock:
            if self._closed:
                raise Sm2DisconnectedError("SM2 device is closed")
            if not self.config.can_bus(bus_idx).enabled:
                raise Sm2InvalidParameterError(
                    f"CAN bus {bus_idx} is not enabled; call configure_can() first"
                )
            self._ensure_no_active_stream_locked(
                bus_idx,
                f"CAN bus {bus_idx} already has an active Sm2CanStream",
            )
            stream = Sm2CanStream(
                self,
                bus_idx,
                max_rx_frames=max_rx_frames,
                rx_queue_size=rx_queue_size,
                idle_poll_interval_s=idle_poll_interval_s,
                shuttle_timeout_s=shuttle_timeout_s,
                max_consecutive_transient=max_consecutive_transient,
                include_status_events=include_status_events,
                clock=self._clock if clock is None else clock,
            )
            self._active_streams.add(stream)
            return stream

    def can_shuttle(
        self,
        bus_idx: int,
        tx_frames: Sequence[Sm2CanFrame] = (),
        *,
        max_rx_frames: int = 256,
        timeout_s: float = 1.0,
    ) -> tuple[FifoStatus, list[Sm2CanFrame]]:
        """Execute one ``0x1C`` CAN shuttle exchange and merge any buffered ``0xFE`` RX frames."""
        if not tx_frames:
            cache_key = (int(bus_idx), int(max_rx_frames))
            req = self._empty_shuttle_req_cache.get(cache_key)
            if req is None:
                req = encode_can_shuttle_request(bus_idx, (), max_rx_frames=max_rx_frames)
                self._empty_shuttle_req_cache[cache_key] = req
        else:
            req = encode_can_shuttle_request(bus_idx, tx_frames, max_rx_frames=max_rx_frames)
        with self._lock:
            resp = self.transport.transact(Opcode.CAN_SHUTTLE, req, timeout_s=timeout_s)
            now_mono = self._clock()
            now_wall = self._wall_clock()
            status, raw_rx_frames = decode_can_shuttle_response(resp, bus_idx=bus_idx)
            self.last_fifo_status = status
            self._has_fifo_status = True
            buffered = self.transport.drain_can_rx(bus_idx)
            if buffered:
                self._can_ts_pacer.observe_frames(bus_idx, buffered)
            bus_cfg = self.config.can_bus(bus_idx)
            bitrate = bus_cfg.bitrate if bus_cfg.enabled else 500_000
            rx_frames = self._can_ts_pacer.stamp_batch(
                bus_idx,
                raw_rx_frames,
                bitrate=bitrate,
                now_mono=now_mono,
                now_wall=now_wall,
            )
            return status, buffered + rx_frames

    def send_can_frames(
        self,
        bus_idx: int,
        frames: Sequence[Sm2CanFrame],
        *,
        timeout_s: float = 1.0,
    ) -> list[Sm2CanFrame]:
        """Transmit CAN / CAN-FD frames via ``0x1C`` and return any piggybacked RX frames."""
        _status, rx = self.can_shuttle(bus_idx, frames, max_rx_frames=256, timeout_s=timeout_s)
        return rx

    def recv_can_frames(
        self,
        bus_idx: int,
        *,
        max_frames: int = 256,
        timeout_s: float = 0.2,
        poll_interval_s: float = 0.002,
    ) -> list[Sm2CanFrame]:
        """Poll ``0x1C`` until at least one CAN frame arrives or ``timeout_s`` expires."""
        deadline = self._clock() + max(0.0, float(timeout_s))
        while True:
            _status, frames = self.can_shuttle(
                bus_idx, (), max_rx_frames=max_frames, timeout_s=max(0.5, timeout_s)
            )
            if frames:
                return frames
            if self._clock() >= deadline:
                return []
            if poll_interval_s > 0.0:
                self._sleep(min(poll_interval_s, max(0.0, deadline - self._clock())))

    def isotp_exchange_sync(  # noqa: PLR0913
        self,
        *,
        tx_id: int,
        rx_id: int,
        pdu: bytes,
        is_extended_id: bool = False,
        tx_ext_addr: int = 0,
        rx_ext_addr: int = 0,
        extended_addressing: bool = False,
        wait_for_response: bool = True,
        timeout_s: float = 5.0,
    ) -> bytes:
        """Execute one synchronous on-chip ISO-TP request/response via opcode ``0x0B``."""
        req = encode_isotp_exchange_request(
            tx_id=tx_id,
            rx_id=rx_id,
            pdu=pdu,
            is_extended_id=is_extended_id,
            tx_ext_addr=tx_ext_addr,
            rx_ext_addr=rx_ext_addr,
            extended_addressing=extended_addressing,
            wait_for_response=wait_for_response,
        )
        with self._lock:
            resp = self.transport.transact(Opcode.ISOTP_EXCHANGE, req, timeout_s=timeout_s)
            if not wait_for_response:
                return b""
            _rx_id, _is_ext, _ea, rx_pdu = decode_isotp_exchange_response(resp)
            return rx_pdu

    def open_isotp(  # noqa: PLR0913
        self,
        *,
        tx_id: int = 0x7E0,
        rx_id: int = 0x7E8,
        bitrate: int = 500_000,
        pins: tuple[int, int] | CanPinMux = (6, 14),
        bus_idx: int | None = None,
        is_extended_id: bool = False,
        pad_frame: bool = True,
        pad_byte: int = 0x00,
        rx_bs: int = 0,
        rx_stmin: int = 0,
        ext_addr: tuple[int, int] | None = None,
        termination_120_ohm: bool | None = None,
        mode: Literal["j2534_hw_fc", "sync_0b"] = "j2534_hw_fc",
        extra_pass_ids: Sequence[int] = (),
        n_bs_ms: int = 1000,
        n_cr_ms: int = 1000,
        wft_max: int = 0,
    ) -> Sm2IsoTpChannel:
        """Configure a CAN bus for hardware-assisted ISO-TP and return an ``Sm2IsoTpChannel``."""
        if mode not in ("j2534_hw_fc", "sync_0b"):
            raise Sm2InvalidParameterError(
                f"invalid ISO-TP mode {mode!r}; expected 'j2534_hw_fc' or 'sync_0b'"
            )
        id_mask = 0x1FFFFFFF if is_extended_id else 0x7FF
        extra_filters = [
            CanFilter(
                filter_type=CanFilterType.PASS,
                mask_id=id_mask,
                pattern_id=int(extra_id),
                is_extended_id=is_extended_id,
            )
            for extra_id in extra_pass_ids
        ]
        if mode == "sync_0b":
            if n_bs_ms < 1 or n_cr_ms < 1:
                raise Sm2InvalidParameterError(
                    f"invalid ISO-TP timing ms: n_bs={n_bs_ms}, n_cr={n_cr_ms}"
                )
            encode_wire_can_id(tx_id, is_extended_id=is_extended_id)
            sync_bus, _sync_mux = resolve_can_pin_mux(pins, bus_idx=bus_idx)
            if sync_bus != 0:
                raise Sm2InvalidParameterError(
                    f"sync_0b ISO-TP mode (opcode 0x0B) only supports CAN0 (bus_idx=0), "
                    f"got bus_idx={sync_bus} for pins={pins}"
                )
            sync_filters = [
                CanFilter(
                    filter_type=CanFilterType.PASS,
                    mask_id=id_mask,
                    pattern_id=rx_id,
                    is_extended_id=is_extended_id,
                ),
                *extra_filters,
            ]
            resolved_bus = self.configure_can(
                bitrate=bitrate,
                pins=pins,
                bus_idx=sync_bus,
                termination_120_ohm=termination_120_ohm,
                mode=0,
                tx_timeout_param=min(MAX_TIMING_MS, max(50, int(n_bs_ms))),
                rx_timeout_param=min(MAX_TIMING_MS, max(50, int(n_cr_ms))),
                filters=sync_filters,
            )
        else:
            filters = [
                CanFilter.flow_control(
                    rx_id=rx_id,
                    tx_id=tx_id,
                    is_extended_id=is_extended_id,
                    pad_frame=pad_frame,
                    pad_byte=pad_byte,
                    rx_bs=rx_bs,
                    rx_stmin=rx_stmin,
                    ext_addr=ext_addr,
                    n_bs_ms=n_bs_ms,
                    n_cr_ms=n_cr_ms,
                    wft_max=wft_max,
                ),
                *extra_filters,
            ]
            resolved_bus = self.configure_can(
                bitrate=bitrate,
                pins=pins,
                bus_idx=bus_idx,
                termination_120_ohm=termination_120_ohm,
                mode=2,
                filters=filters,
            )
        return Sm2IsoTpChannel(
            self,
            bus_idx=resolved_bus,
            tx_id=tx_id,
            rx_id=rx_id,
            is_extended_id=is_extended_id,
            pad_frame=pad_frame,
            pad_byte=pad_byte,
            ext_addr=ext_addr,
            mode=mode,
            n_cr_timeout_s=max(0.05, float(n_cr_ms) / 1000.0),
            clock=self._clock,
            sleep=self._sleep,
        )

    def configure_kline(  # noqa: PLR0913
        self,
        *,
        baudrate: int = 10400,
        k_pin: int = 7,
        l_pin: int = 15,
        k_line_only: bool = False,
        p1_max_ms: int = 20,
        p3_min_ms: int = 55,
        p4_min_ms: int = 5,
        data_bits: int = 8,
        parity: Literal["none", "odd", "even"] = "none",
        remap_6_14_to_can: bool = False,
        allow_p3_less_than_p1: bool = False,
        no_checksum: bool = False,
        timeout_s: float = 2.0,
    ) -> Sm2KLineChannel:
        """Enable and configure the SUART/K-Line interface and return an ``Sm2KLineChannel``."""
        if parity not in ("none", "odd", "even"):
            raise Sm2InvalidParameterError(
                f"invalid K-Line parity {parity!r}; expected 'none', 'odd', or 'even'"
            )
        flags = SuartFlags.NONE
        if remap_6_14_to_can and k_pin == 6 and l_pin == 14:
            flags |= SuartFlags.REMAP_6_14_TO_CAN
        if parity == "odd":
            flags |= SuartFlags.ODD_PARITY
        elif parity == "even":
            flags |= SuartFlags.EVEN_PARITY

        suart_cfg = SuartConfig(
            enabled=True,
            baudrate=baudrate,
            tx_pin=k_pin,
            rx_pin=k_pin,
            l_pin=0 if k_line_only else l_pin,
            mode=SuartMode.ISO_KLINE,
            p4_min_ms=p4_min_ms,
            p3_min_ms=p3_min_ms,
            data_bits=data_bits,
            flags=flags,
            p1_max_ms=p1_max_ms,
            allow_p3_less_than_p1=allow_p3_less_than_p1,
        )
        with self._lock:
            candidate = copy.deepcopy(self.config)
            candidate.suart = suart_cfg
            self.commit_config(candidate, timeout_s=timeout_s)
        return Sm2KLineChannel(
            self,
            no_checksum=no_checksum,
            clock=self._clock,
            sleep=self._sleep,
        )

    def disable_kline(self, *, timeout_s: float = 2.0) -> FifoStatus:
        """Disable the SUART / K-Line interface."""
        with self._lock:
            candidate = copy.deepcopy(self.config)
            candidate.suart = SuartConfig(enabled=False)
            return self.commit_config(candidate, timeout_s=timeout_s)

    def suart_shuttle(
        self,
        tx_words: Sequence[int] = (),
        *,
        max_rx_words: int = 512,
        timeout_s: float = 1.0,
    ) -> tuple[FifoStatus, list[int]]:
        """Execute one ``0x1D`` SUART shuttle exchange and merge any buffered ``0xFE`` RX words."""
        req = encode_suart_shuttle_request(tx_words, max_rx_words=max_rx_words)
        with self._lock:
            resp = self.transport.transact(Opcode.SUART_SHUTTLE, req, timeout_s=timeout_s)
            status, words = decode_suart_shuttle_response(resp)
            self.last_fifo_status = status
            self._has_fifo_status = True
            buffered = self.transport.drain_suart_rx()
            return status, buffered + words

    def kline_five_baud_init(
        self,
        target_address: int,
        *,
        flags: FiveBaudFlags = FiveBaudFlags.ISO9141,
        timings: FiveBaudTimings | None = None,
        extra_rx_bytes: int = 1,
        timeout_s: float = 5.0,
    ) -> FiveBaudResult:
        """Perform ISO 9141 / ISO 14230 5-baud initialization (``0x04``)."""
        req = encode_five_baud_init_request(
            target_address,
            flags=flags,
            extra_rx_bytes=extra_rx_bytes,
            timings=timings,
        )
        with self._lock:
            resp = self.transport.transact(Opcode.KLINE_FIVE_BAUD_INIT, req, timeout_s=timeout_s)
            if not resp:
                raise Sm2TimeoutError("5-baud init received no response from ECU")
            return decode_five_baud_init_response(resp)

    def kline_fast_init(  # noqa: PLR0913
        self,
        tx_msg: bytes,
        *,
        timings: FastInitTimings | None = _DEFAULT_FAST_INIT_TIMINGS,
        append_checksum: bool = True,
        verify_response_checksum: bool = True,
        max_rx_bytes: int = 0x1020,
        timeout_s: float = 5.0,
    ) -> bytes:
        """Perform ISO 14230 / KWP2000 Fast Initialization (``0x10`` / ``0x08``)."""
        op, payload = encode_fast_init_request(
            tx_msg,
            timings=timings,
            max_rx_bytes=max_rx_bytes,
            append_checksum=append_checksum,
        )
        with self._lock:
            resp = self.transport.transact(op, payload, timeout_s=timeout_s)
            if max_rx_bytes == 0:
                return b""
            if not resp:
                raise Sm2TimeoutError("FAST_INIT received no response from ECU")
            if verify_response_checksum:
                return verify_and_strip_kline_checksum(resp)
            return resp


__all__ = ["Sm2Device", "Sm2IsoTpChannel", "Sm2KLineChannel"]
