"""``python-can`` compatible CAN / CAN-FD bus backend for Scanmatik 2 Pro.

Works seamlessly both when ``python-can`` is installed (inheriting from
``can.BusABC`` and emitting/accepting ``can.Message``) and in standalone
environments without ``python-can`` (using ``Sm2CanFrame``).
"""

from __future__ import annotations

import contextlib
import importlib
import time
from collections import deque
from typing import TYPE_CHECKING, Any, Protocol, Self, cast

from nulz_sm2.config import CanFilter, CanFilterType, CanPinMux
from nulz_sm2.device import Sm2Device
from nulz_sm2.errors import Sm2Error, Sm2InvalidParameterError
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


def _convert_can_filters(can_filters: Sequence[dict[str, Any]] | None) -> list[CanFilter] | None:
    if can_filters is None or len(can_filters) == 0:
        return None
    out: list[CanFilter] = []
    for flt in can_filters:
        can_id = int(flt["can_id"])
        can_mask = int(flt["can_mask"])
        is_ext = bool(flt.get("extended", can_id > 0x7FF or can_mask > 0x7FF))
        out.append(
            CanFilter(
                filter_type=CanFilterType.PASS,
                mask_id=can_mask & (0x1FFFFFFF if is_ext else 0x7FF),
                pattern_id=can_id & (0x1FFFFFFF if is_ext else 0x7FF),
                is_extended_id=is_ext,
            )
        )
    return out


def _sm2_frame_to_message(
    frame: Sm2CanFrame,
    *,
    channel: int | str | None = None,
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
        is_rx=True,
    )


def _message_to_sm2_frame(msg: Sm2CanFrame | CanMessageLike, *, bus_idx: int) -> Sm2CanFrame:
    if isinstance(msg, Sm2CanFrame):
        return msg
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
        sleep: Callable[[float], None] = time.sleep,
        **kwargs: object,
    ) -> None:
        if fd and data_bitrate <= 0:
            raise Sm2InvalidParameterError("data_bitrate must be > 0 when fd=True")

        self._owns_device = device is None
        if device is None:
            if serial is not None:
                self.device = Sm2Device.open(serial=serial)
            elif isinstance(channel, int) or str(channel).isdigit():
                self.device = Sm2Device.open(index=int(channel))
            else:
                self.device = Sm2Device.open(serial=str(channel))
        else:
            self.device = device

        self._clock = clock
        self._sleep = sleep
        self._bitrate = int(bitrate)
        self._pins = pins
        self._fd = bool(fd)
        self._data_bitrate = int(data_bitrate) if fd else 0
        self._listen_only = bool(listen_only)
        self._termination_120_ohm = termination_120_ohm
        self._receive_own_messages = bool(receive_own_messages)
        self._rx_queue: deque[Sm2CanFrame] = deque(maxlen=4096)
        self._is_shutdown = False
        self.channel_info = f"Scanmatik 2 Pro (channel={channel}, pins={pins})"

        hw_filters = _convert_can_filters(can_filters)
        self.bus_idx = self.device.configure_can(
            bitrate=self._bitrate,
            pins=self._pins,
            bus_idx=bus_idx,
            fd_data_bitrate=self._data_bitrate,
            listen_only=self._listen_only,
            termination_120_ohm=self._termination_120_ohm,
            filters=hw_filters,
        )

        if _BusBase is not object:
            super().__init__(
                channel=channel,
                can_filters=can_filters,
                receive_own_messages=receive_own_messages,
                **kwargs,
            )

    def _apply_filters(self, filters: Sequence[dict[str, Any]] | None) -> None:
        hw_filters = _convert_can_filters(filters)
        self.device.configure_can(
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
                self._rx_queue.append(frame)

    def set_filters(self, filters: Sequence[dict[str, Any]] | None = None) -> None:
        if _BusBase is not object:
            super().set_filters(filters)  # type: ignore[misc]
        else:
            self._apply_filters(filters)

    def send(self, msg: Sm2CanFrame | CanMessageLike, timeout: float | None = None) -> None:
        frame = _message_to_sm2_frame(msg, bus_idx=self.bus_idx)
        rx = self.device.send_can_frames(
            self.bus_idx,
            [frame],
            timeout_s=1.0 if timeout is None else max(0.05, float(timeout)),
        )
        self._enqueue_bus_frames(rx)
        if self._receive_own_messages:
            self._rx_queue.append(frame)

    def _recv_internal(self, timeout: float | None) -> tuple[CanMessageLike | None, bool]:
        if self._rx_queue:
            return _sm2_frame_to_message(self._rx_queue.popleft(), channel=self.bus_idx), True

        if timeout is None:
            # Blocking wait in short slices so shutdown interrupts promptly
            while not self._is_shutdown:
                polled = self.device.recv_can_frames(self.bus_idx, max_frames=128, timeout_s=0.1)
                self._enqueue_bus_frames(polled)
                if self._rx_queue:
                    return _sm2_frame_to_message(
                        self._rx_queue.popleft(), channel=self.bus_idx
                    ), True
            return None, True

        deadline = self._clock() + max(0.0, float(timeout))
        while True:
            rem = max(0.0, deadline - self._clock())
            polled = self.device.recv_can_frames(self.bus_idx, max_frames=128, timeout_s=rem)
            self._enqueue_bus_frames(polled)
            if self._rx_queue:
                return _sm2_frame_to_message(self._rx_queue.popleft(), channel=self.bus_idx), True
            if self._clock() >= deadline:
                return None, True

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
        with contextlib.suppress(Sm2Error):
            self.device.disable_can(self.bus_idx)
        if self._owns_device:
            self.device.close()
        if _BusBase is not object:
            super().shutdown()  # type: ignore[misc]

    def close(self) -> None:
        self.shutdown()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.shutdown()
