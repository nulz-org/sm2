"""``python-can`` compatible CAN / CAN-FD bus backend for Scanmatik 2 Pro.

Works seamlessly both when ``python-can`` is installed (inheriting from
``can.BusABC`` and emitting/accepting ``can.Message``) and in standalone
environments without ``python-can`` (using ``Sm2CanFrame``).
"""

from __future__ import annotations

import contextlib
import dataclasses
import importlib
import time
from collections import deque
from typing import TYPE_CHECKING, Any, Protocol, Self, cast

from nulz_sm2.config import (
    CAN_MAX_FILTERS,
    CanFilter,
    CanFilterType,
    CanPinMux,
    resolve_can_pin_mux,
)
from nulz_sm2.device import Sm2Device
from nulz_sm2.errors import Sm2DisconnectedError, Sm2Error, Sm2InvalidParameterError
from nulz_sm2.protocol import FifoClearMask, Sm2CanFrame

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


class CanMessageLike(Protocol):
    """Minimal protocol shared by ``python-can`` ``Message`` and ``Sm2CanFrame``."""

    @property
    def arbitration_id(self) -> int: ...

    @property
    def data(self) -> bytes | bytearray: ...


try:
    _python_can: Any = importlib.import_module("can")
    _BusBase: Any = _python_can.BusABC
    _CanMessage: Callable[..., CanMessageLike] | None = _python_can.Message
except ImportError:  # pragma: no cover - exercised when python-can is absent
    _python_can = None
    _BusBase = object
    _CanMessage = None


def _convert_can_filters(
    can_filters: Sequence[dict[str, Any]] | None,
) -> tuple[list[CanFilter] | None, bool]:
    """Translate ``python-can`` filter dicts to SM2 hardware filters.

    Returns ``(hw_filters, hw_filtered)`` where ``hw_filtered`` is ``False`` when
    the expanded filter list exceeds ``CAN_MAX_FILTERS`` and falls back to software
    filtering in ``can.BusABC``.
    """
    if can_filters is None or len(can_filters) == 0:
        return None, True
    out: list[CanFilter] = []
    for flt in can_filters:
        can_id = int(flt["can_id"])
        can_mask = int(flt["can_mask"])
        ext_opt = flt.get("extended")
        if ext_opt is None:
            masked_id = can_id & can_mask
            if masked_id <= 0x7FF:
                out.append(
                    CanFilter(
                        filter_type=CanFilterType.PASS,
                        mask_id=can_mask & 0x7FF,
                        pattern_id=masked_id & 0x7FF,
                        is_extended_id=False,
                    )
                )
            out.append(
                CanFilter(
                    filter_type=CanFilterType.PASS,
                    mask_id=can_mask & 0x1FFFFFFF,
                    pattern_id=masked_id & 0x1FFFFFFF,
                    is_extended_id=True,
                )
            )
        else:
            is_ext = bool(ext_opt)
            id_mask = 0x1FFFFFFF if is_ext else 0x7FF
            out.append(
                CanFilter(
                    filter_type=CanFilterType.PASS,
                    mask_id=can_mask & id_mask,
                    pattern_id=(can_id & can_mask) & id_mask,
                    is_extended_id=is_ext,
                )
            )
    if len(out) > CAN_MAX_FILTERS:
        return None, False
    return out, True


def _sm2_frame_to_message(
    frame: Sm2CanFrame,
    *,
    channel: int | str | None = None,
    is_rx: bool = True,
) -> CanMessageLike:
    if _CanMessage is None:
        return frame
    return _CanMessage(
        timestamp=frame.timestamp_s,
        arbitration_id=frame.arbitration_id,
        is_extended_id=frame.is_extended_id,
        is_remote_frame=False,
        is_fd=frame.is_fd,
        bitrate_switch=frame.bitrate_switch,
        error_state_indicator=frame.error_state_indicator,
        dlc=len(frame.data),
        data=frame.data,
        channel=channel,
        is_rx=is_rx,
    )


def _message_to_sm2_frame(msg: Sm2CanFrame | CanMessageLike, *, bus_idx: int) -> Sm2CanFrame:
    if isinstance(msg, Sm2CanFrame):
        return msg if msg.bus_idx == bus_idx else dataclasses.replace(msg, bus_idx=bus_idx)
    if getattr(msg, "is_remote_frame", False):
        raise Sm2InvalidParameterError("SM2 wire protocol does not support CAN RTR frames")
    return Sm2CanFrame(
        arbitration_id=int(msg.arbitration_id),
        data=bytes(msg.data),
        is_extended_id=bool(getattr(msg, "is_extended_id", False)),
        is_fd=bool(getattr(msg, "is_fd", False)),
        bitrate_switch=bool(getattr(msg, "bitrate_switch", False)),
        error_state_indicator=bool(getattr(msg, "error_state_indicator", False)),
        bus_idx=bus_idx,
    )


def _open_device_for_channel(channel: int | str, serial: str | None) -> Sm2Device:
    if serial is not None:
        return Sm2Device.open(serial=serial)
    if isinstance(channel, int):
        if channel >= 100:
            return Sm2Device.open(serial=str(channel))
        return Sm2Device.open(index=channel)
    ch_str = str(channel)
    if ch_str.isdigit() and int(ch_str) < 100:
        return Sm2Device.open(index=int(ch_str))
    return Sm2Device.open(serial=ch_str)


class Sm2CanBus(_BusBase):  # type: ignore[misc]
    """Native ``python-can`` Bus implementation for Scanmatik 2 Pro over ``libusb``."""

    def __init__(  # noqa: PLR0913
        self,
        channel: int | str = 0,
        *,
        bitrate: int = 500_000,
        pins: tuple[int, int] | CanPinMux = (6, 14),
        bus_idx: int | None = None,
        fd: bool = False,
        data_bitrate: int = 0,
        listen_only: bool = False,
        termination_120_ohm: bool | None = None,
        serial: str | None = None,
        can_filters: Sequence[dict[str, Any]] | None = None,
        receive_own_messages: bool = False,
        device: Sm2Device | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        **kwargs: object,
    ) -> None:
        if fd and data_bitrate <= 0:
            raise Sm2InvalidParameterError("data_bitrate must be > 0 when fd=True")
        resolved_bus, _mux = resolve_can_pin_mux(pins, bus_idx=bus_idx)

        self._owns_device = device is None
        self.device = _open_device_for_channel(channel, serial) if device is None else device

        self._clock = clock
        self._wall_clock = wall_clock
        self._sleep = sleep
        self._bitrate = int(bitrate)
        self._pins = pins
        self._fd = bool(fd)
        self._data_bitrate = int(data_bitrate) if fd else 0
        self._listen_only = bool(listen_only)
        self._termination_120_ohm = termination_120_ohm
        self._receive_own_messages = bool(receive_own_messages)
        self._hw_filtered: bool = True
        self._rx_queue: deque[tuple[Sm2CanFrame, bool]] = deque(maxlen=4096)
        self._is_shutdown = True
        self.bus_idx = resolved_bus
        self.channel_info = f"Scanmatik 2 Pro (channel={channel}, pins={pins})"

        try:
            if _BusBase is not object:
                # BusABC.__init__ calls set_filters(can_filters) -> _apply_filters(),
                # which performs the single configure_can() commit and flips _is_shutdown = False.
                super().__init__(
                    channel=channel,
                    can_filters=can_filters,
                    receive_own_messages=receive_own_messages,
                    **kwargs,
                )
            else:
                self._apply_filters(can_filters)
                self._is_shutdown = False
        except Exception:
            if self._owns_device:
                self.device.close()
            raise

    def _apply_filters(self, filters: Sequence[dict[str, Any]] | None) -> None:
        hw_filters, self._hw_filtered = _convert_can_filters(filters)
        self.bus_idx = self.device.configure_can(
            bitrate=self._bitrate,
            pins=self._pins,
            bus_idx=self.bus_idx,
            fd_data_bitrate=self._data_bitrate,
            listen_only=self._listen_only,
            termination_120_ohm=self._termination_120_ohm,
            filters=hw_filters,
        )

    def _enqueue_bus_frames(self, frames: Sequence[Sm2CanFrame]) -> None:
        for frame in frames:
            if not frame.is_status_event:
                self._rx_queue.append((frame, True))

    def set_filters(self, filters: Sequence[dict[str, Any]] | None = None) -> None:
        if _BusBase is not object:
            super().set_filters(filters)  # type: ignore[misc]
        else:
            self._apply_filters(filters)

    def send(self, msg: Sm2CanFrame | CanMessageLike, timeout: float | None = None) -> None:
        if self._is_shutdown:
            raise Sm2DisconnectedError("SM2 CAN bus is shut down")
        frame = _message_to_sm2_frame(msg, bus_idx=self.bus_idx)
        rx = self.device.send_can_frames(
            self.bus_idx,
            [frame],
            timeout_s=1.0 if timeout is None else max(0.05, float(timeout)),
        )
        self._enqueue_bus_frames(rx)
        if self._receive_own_messages:
            echoed = dataclasses.replace(frame, timestamp_s=self._wall_clock())
            self._rx_queue.append((echoed, False))

    def _pop_queued_message(self) -> tuple[CanMessageLike, bool]:
        frame, is_rx = self._rx_queue.popleft()
        msg = _sm2_frame_to_message(frame, channel=self.bus_idx, is_rx=is_rx)
        return msg, bool(self._hw_filtered and is_rx)

    def _recv_internal(self, timeout: float | None) -> tuple[CanMessageLike | None, bool]:
        if self._rx_queue:
            return self._pop_queued_message()

        if timeout is None:
            # Blocking wait in short slices so shutdown interrupts promptly
            while not self._is_shutdown:
                polled = self.device.recv_can_frames(self.bus_idx, max_frames=128, timeout_s=0.1)
                self._enqueue_bus_frames(polled)
                if self._rx_queue:
                    return self._pop_queued_message()
            return None, bool(self._hw_filtered)

        deadline = self._clock() + max(0.0, float(timeout))
        while True:
            rem = max(0.0, deadline - self._clock())
            polled = self.device.recv_can_frames(self.bus_idx, max_frames=128, timeout_s=rem)
            self._enqueue_bus_frames(polled)
            if self._rx_queue:
                return self._pop_queued_message()
            if self._clock() >= deadline:
                return None, bool(self._hw_filtered)

    def recv(self, timeout: float | None = None) -> CanMessageLike | None:
        if _BusBase is not object:
            return cast("CanMessageLike | None", super().recv(timeout=timeout))  # type: ignore[misc]
        msg, _filtered = self._recv_internal(timeout)
        return msg

    def flush_rx(self) -> None:
        self._rx_queue.clear()
        clear_bit = (FifoClearMask.CAN0_RX, FifoClearMask.CAN1_RX, FifoClearMask.CAN2_RX)[
            self.bus_idx
        ]
        self.device.clear_fifos(clear_bit)

    def read_vbatt(self) -> float:
        """Convenience helper returning OBD pin 16 battery voltage in volts."""
        return float(self.device.read_vbatt())

    def shutdown(self) -> None:
        if self._is_shutdown:
            return
        self._is_shutdown = True
        if self._owns_device:
            self.device.close()
        else:
            with contextlib.suppress(Sm2Error):
                self.device.disable_can(self.bus_idx)
        if _BusBase is not object:
            super().shutdown()  # type: ignore[misc]

    def close(self) -> None:
        self.shutdown()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.shutdown()
