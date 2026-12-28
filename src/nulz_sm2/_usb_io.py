"""Internal USB protocol typing, error classification, and transaction safety helpers."""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING, Protocol, TypeVar, runtime_checkable

import usb.core
import usb.util

from nulz_sm2.errors import (
    Sm2DisconnectedError,
    Sm2Error,
    Sm2InvalidParameterError,
    Sm2TimeoutError,
    Sm2UsbIoError,
)
from nulz_sm2.protocol import (
    DEFAULT_USB_CHUNK_SIZE,
    HEADER_SIZE,
    SM2_USB_PID,
    SM2_USB_VID,
    AsyncEvents,
    Opcode,
    Sm2CanFrame,
    decode_device_info,
)

if TYPE_CHECKING:
    from collections import deque
    from collections.abc import Callable, Iterable, Iterator, Sequence

_T = TypeVar("_T")
_TransportT = TypeVar("_TransportT", bound="Sm2Transport")


@runtime_checkable
class UsbDeviceLike(Protocol):
    """Minimal subset of ``usb.core.Device`` needed by ``Sm2UsbTransport``."""

    def write(self, endpoint: int, data: bytes, timeout: int | None = None) -> int: ...

    def read(
        self, endpoint: int, size_or_buffer: int, timeout: int | None = None
    ) -> Iterable[int]: ...


class _UsbEndpointLike(Protocol):
    bmAttributes: int  # noqa: N815
    bEndpointAddress: int  # noqa: N815
    wMaxPacketSize: int  # noqa: N815


class _UsbInterfaceLike(Protocol):
    bInterfaceNumber: int  # noqa: N815

    def __iter__(self) -> Iterator[_UsbEndpointLike]: ...


class PyUsbDevice(UsbDeviceLike, Protocol):
    """Extended ``pyusb`` device protocol used during enumeration and interface claim."""

    bus: int | None
    address: int | None
    iSerialNumber: int  # noqa: N815

    def get_active_configuration(self) -> Iterable[_UsbInterfaceLike]: ...

    def set_configuration(self) -> None: ...

    def is_kernel_driver_active(self, _interface: int) -> bool: ...

    def detach_kernel_driver(self, _interface: int) -> None: ...


@runtime_checkable
class Sm2Transport(Protocol):
    """Abstract SM2 packet transport (implemented by ``Sm2UsbTransport`` and mock transports)."""

    def transact(
        self,
        opcode: int,
        payload: bytes = b"",
        *,
        timeout_s: float = 2.0,
    ) -> bytes: ...

    def poll_async_events(self, *, timeout_s: float = 0.5) -> AsyncEvents: ...

    def drain_can_rx(self, bus_idx: int, *, max_frames: int | None = None) -> list[Sm2CanFrame]: ...

    def drain_suart_rx(self, *, max_words: int | None = None) -> list[int]: ...

    def clear_rx_queues(self, *, can_buses: tuple[int, ...] = (), suart: bool = False) -> None: ...

    def ping(self, token: bytes | None = None, *, timeout_s: float = 1.0) -> bool: ...

    def close(self) -> None: ...


def is_usb_timeout_exc(exc: Exception) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    errno = getattr(exc, "errno", None)
    if errno in (60, 110):  # ETIMEDOUT on macOS / Linux
        return True
    if getattr(exc, "backend_error_code", None) == -7:  # LIBUSB_ERROR_TIMEOUT
        return True
    return "timed out" in str(exc).lower()


def is_usb_disconnect_exc(exc: Exception) -> bool:
    errno = getattr(exc, "errno", None)
    if errno in (6, 19):  # ENXIO / ENODEV
        return True
    if getattr(exc, "backend_error_code", None) == -4:  # LIBUSB_ERROR_NO_DEVICE
        return True
    text = str(exc).lower()
    return "no such device" in text or "disconnected" in text


def is_usb_io_error_exc(exc: Exception) -> bool:
    """Return True for transient USB bulk I/O or pipe-stall errors (EIO/EPIPE/EINTR)."""
    errno = getattr(exc, "errno", None)
    if errno in (4, 5, 32):  # EINTR, EIO, EPIPE
        return True
    if getattr(exc, "backend_error_code", None) in (-1, -9, -10):
        # Match libusb I/O (-1), pipe stall (-9), and interrupted (-10) codes.
        return True
    text = str(exc).lower()
    return "input/output error" in text or "pipe error" in text


def extract_usb_error_codes(exc: Exception) -> tuple[int | None, int | None]:
    raw_errno = getattr(exc, "errno", None)
    raw_backend = getattr(exc, "backend_error_code", None)
    errno = (
        int(raw_errno) if isinstance(raw_errno, int) and not isinstance(raw_errno, bool) else None
    )
    backend = (
        int(raw_backend)
        if isinstance(raw_backend, int) and not isinstance(raw_backend, bool)
        else None
    )
    return errno, backend


def translate_usb_error(exc: Exception, *, is_write: bool, size: int) -> Sm2Error:
    """Classify a backend USB write/read exception into the SM2 error hierarchy."""
    if is_usb_timeout_exc(exc):
        if is_write:
            return Sm2TimeoutError(f"SM2 USB bulk OUT timed out ({size} bytes)")
        return Sm2TimeoutError(f"SM2 USB bulk IN timed out (wanted {size} bytes)")
    direction = "write" if is_write else "read"
    pipe = "OUT" if is_write else "IN"
    if is_usb_disconnect_exc(exc):
        return Sm2DisconnectedError(f"SM2 USB device disconnected during {direction}: {exc}")
    if is_usb_io_error_exc(exc):
        errno, backend_code = extract_usb_error_codes(exc)
        return Sm2UsbIoError(
            f"SM2 USB bulk {pipe} failed: {exc}",
            errno=errno,
            backend_error_code=backend_code,
            recovered=False,
        )
    return Sm2Error(f"SM2 USB bulk {pipe} failed: {exc}")


def is_idempotent_transaction(opcode: int, payload: bytes) -> bool:
    """Return True when repeating an exchange after pipe recovery cannot double-transmit."""
    if opcode == Opcode.CAN_SHUTTLE:
        # 3-byte payload is [bus_idx:u8][max_rx:u16] with zero TX CAN frames.
        return len(payload) == 3
    return opcode in (Opcode.READ_VOLTAGES, Opcode.GET_DEVICE_INFO)


def discover_bulk_endpoints(usb_dev: PyUsbDevice) -> tuple[int, int, int, int]:
    """Discover ``(interface_number, ep_out, ep_in, chunk_size)`` from USB descriptors."""
    cfg = usb_dev.get_active_configuration()
    for intf in cfg:
        ep_out = None
        ep_in = None
        mps = DEFAULT_USB_CHUNK_SIZE
        for ep in intf:
            if usb.util.endpoint_type(ep.bmAttributes) != usb.util.ENDPOINT_TYPE_BULK:
                continue
            direction = usb.util.endpoint_direction(ep.bEndpointAddress)
            if direction == usb.util.ENDPOINT_OUT and ep_out is None:
                ep_out = int(ep.bEndpointAddress)
            elif direction == usb.util.ENDPOINT_IN and ep_in is None:
                ep_in = int(ep.bEndpointAddress)
                if getattr(ep, "wMaxPacketSize", 0):
                    mps = int(ep.wMaxPacketSize)
        if ep_out is not None and ep_in is not None:
            return int(intf.bInterfaceNumber), ep_out, ep_in, max(HEADER_SIZE, mps)
    raise Sm2DisconnectedError(
        "SM2 Pro USB device has no active bulk IN/OUT endpoints "
        "(ensure external 12V power is connected to OBD pin 16)"
    )


def claim_usb_device(dev: PyUsbDevice) -> tuple[int, int, int, int]:
    """Configure, detach kernel driver if active, and claim the SM2 bulk USB interface."""
    try:
        try:
            dev.get_active_configuration()
        except (usb.core.USBError, ValueError):
            dev.set_configuration()
        intf_num, ep_out, ep_in, chunk_size = discover_bulk_endpoints(dev)
        with contextlib.suppress(usb.core.USBError, OSError, NotImplementedError):
            if dev.is_kernel_driver_active(intf_num):
                dev.detach_kernel_driver(intf_num)
        usb.util.claim_interface(dev, intf_num)
    except Sm2Error:
        with contextlib.suppress(usb.core.USBError, OSError, NotImplementedError):
            usb.util.dispose_resources(dev)
        raise
    except (usb.core.USBError, OSError, ValueError, NotImplementedError) as exc:
        with contextlib.suppress(usb.core.USBError, OSError, NotImplementedError):
            usb.util.dispose_resources(dev)
        raise Sm2DisconnectedError(f"failed to claim SM2 Pro USB interface: {exc}") from exc
    return intf_num, ep_out, ep_in, chunk_size


def read_usb_serial(dev: PyUsbDevice) -> str | None:
    if not getattr(dev, "iSerialNumber", 0):
        return None
    try:
        raw = usb.util.get_string(dev, dev.iSerialNumber)
    except (usb.core.USBError, OSError, ValueError, NotImplementedError):
        return None
    return str(raw) if raw else None


def select_usb_device(
    devices: Sequence[PyUsbDevice],
    *,
    index: int,
    serial: str | None,
    bus: int | None,
    address: int | None,
) -> PyUsbDevice:
    if (bus is None) != (address is None):
        raise Sm2InvalidParameterError("bus and address must both be specified together")
    if bus is not None and address is not None:
        for dev in devices:
            if getattr(dev, "bus", None) == bus and getattr(dev, "address", None) == address:
                return dev
    elif serial is not None:
        for dev in devices:
            if read_usb_serial(dev) == serial:
                return dev
    elif 0 <= index < len(devices):
        return devices[index]

    raise Sm2DisconnectedError(
        "requested SM2 Pro USB device not found "
        f"(index={index}, serial={serial}, bus={bus}, address={address})"
    )


def drain_deque(queue: deque[_T], max_items: int | None = None) -> list[_T]:
    """Pop up to ``max_items`` entries (or all entries) from the left of ``queue``."""
    out: list[_T] = []
    while queue and (max_items is None or len(out) < max_items):
        out.append(queue.popleft())
    return out


def release_usb_device(dev: object, interface_number: int | None) -> None:
    """Release an owned PyUSB interface and dispose device resources safely."""
    with contextlib.suppress(usb.core.USBError, OSError, NotImplementedError):
        if interface_number is not None:
            with contextlib.suppress(usb.core.USBError, OSError, NotImplementedError):
                usb.util.release_interface(dev, interface_number)
        usb.util.dispose_resources(dev)


def open_windows_smndis_device(
    dev: PyUsbDevice,
    exc: Sm2DisconnectedError,
    *,
    platform: str,
    find_devices: Callable[[], list[PyUsbDevice]],
    open_smndis: Callable[[], _T],
) -> _T:
    """Validate and open the Windows SmNdis bulk fallback when libusb cannot claim ``dev``."""
    cause = exc.__cause__
    unsupported = isinstance(cause, NotImplementedError) or (
        getattr(cause, "backend_error_code", None) == -12
    )
    if platform != "win32" or not unsupported:
        raise exc
    if (getattr(dev, "idVendor", None), getattr(dev, "idProduct", None)) != (
        SM2_USB_VID,
        SM2_USB_PID,
    ):
        raise exc
    devices = find_devices()
    if len(devices) != 1:
        raise Sm2DisconnectedError(
            "SmNdis fallback requires exactly one connected SM2 adapter"
        ) from exc
    if (
        dev.bus is None
        or dev.address is None
        or (devices[0].bus, devices[0].address) != (dev.bus, dev.address)
    ):
        raise Sm2DisconnectedError("SM2 device changed during Windows fallback") from exc
    return open_smndis()


def open_by_device_info_serial(
    devices: Sequence[PyUsbDevice],
    serial: str,
    *,
    open_claimed: Callable[[PyUsbDevice], _TransportT],
) -> _TransportT:
    """Probe SM2 devices lacking USB ``iSerialNumber`` via read-only ``0x83`` info."""
    for dev in devices:
        if getattr(dev, "iSerialNumber", 0):
            continue
        try:
            transport = open_claimed(dev)
        except Sm2Error:
            continue
        try:
            info = decode_device_info(
                transport.transact(Opcode.GET_DEVICE_INFO, b"", timeout_s=1.0)
            )
        except Sm2Error:
            transport.close()
            continue
        except BaseException:
            transport.close()
            raise
        if str(info.serial_number) == serial:
            return transport
        transport.close()
    raise Sm2DisconnectedError(f"requested SM2 Pro USB device not found (serial={serial})")
