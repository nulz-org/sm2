"""Exception hierarchy and ``SMSTATUS`` error codes for the SM2 Pro driver."""

from __future__ import annotations

from enum import IntEnum


class SmStatus(IntEnum):
    """Adapter wire status codes returned in byte 0 of SM2 reply headers."""

    SUCCESS = 0x00
    INVALID_PARAMETER = 0x01
    TXTIMEOUT = 0x02
    INVALID_RESPONSE = 0x03
    INVALID_INTERFACE = 0x04
    RADIOLINK_DENIED = 0x05
    UNSUCCESSFUL = 0x06
    APPINITFAILED = 0x07
    REQUEST_REJECTED = 0x08
    DEVICE_NOT_FOUND = 0x09
    ABORTED = 0x0A
    NO_RESPONSE = 0x0B
    LOW_RESOURCES = 0x0C
    NO_RADIO_DONGLE_FOUND = 0x0D
    OPERATION_WAS_NEVER_PERFORMED = 0x0E
    FILE_IO_ERROR = 0x0F
    INVALID_LENGTH = 0x10
    NO_USB_HOST_HARDWARE_FOUND = 0x16
    UNSUPPORTED = 0x18
    DEVICE_IN_USE = 0x1A
    WIRELESS_CREDENTIALS_WRONG = 0x21


_DISCONNECT_STATUSES = frozenset(
    {
        SmStatus.DEVICE_NOT_FOUND,
        SmStatus.RADIOLINK_DENIED,
        SmStatus.NO_USB_HOST_HARDWARE_FOUND,
        SmStatus.DEVICE_IN_USE,
    }
)


class Sm2Error(RuntimeError):
    """Base error for Scanmatik 2 / 2 Pro driver failures."""


class Sm2InvalidParameterError(Sm2Error, ValueError):
    """Raised on invalid pin, voltage, timing, bitrate, or frame parameters."""


class Sm2ProtocolError(Sm2Error):
    """Raised on wire framing, header checksum, or malformed reply errors."""


class Sm2TimeoutError(Sm2Error):
    """Raised on USB or bus-level communication timeouts."""


class Sm2DisconnectedError(Sm2Error):
    """Raised when the SM2 Pro USB device is missing, unplugged, or powered off."""


class Sm2UsbIoError(Sm2Error):
    """Raised on USB bulk I/O or pipe-stall errors (for example, Errno 5 EIO or EPIPE)."""

    def __init__(
        self,
        message: str,
        *,
        errno: int | None = None,
        backend_error_code: int | None = None,
        recovered: bool = False,
    ) -> None:
        super().__init__(message)
        self.errno = errno
        self.backend_error_code = backend_error_code
        self.recovered = bool(recovered)


class Sm2StatusError(Sm2Error):
    """Raised when the adapter returns a non-zero ``SMSTATUS`` code."""

    def __init__(
        self, status: int, message: str | None = None, *, opcode: int | None = None
    ) -> None:
        self.status_code = int(status) & 0xFF
        try:
            self.status: SmStatus | None = SmStatus(self.status_code)
            name = f"SMSTATUS_{self.status.name}"
        except ValueError:
            self.status = None
            name = f"SMSTATUS_0x{self.status_code:02X}"
        self.opcode = opcode
        op_prefix = f"opcode 0x{opcode:02X}: " if opcode is not None else ""
        detail = f" ({message})" if message is not None and message != "" else ""
        super().__init__(f"{op_prefix}{name} (0x{self.status_code:02X}){detail}")


def raise_for_status(status: int, *, opcode: int | None = None, message: str | None = None) -> None:
    """Raise the appropriate ``Sm2Error`` subclass when ``status != 0``."""
    code = int(status) & 0xFF
    if code == SmStatus.SUCCESS:
        return
    if code in (SmStatus.NO_RESPONSE, SmStatus.TXTIMEOUT):
        name = SmStatus(code).name
        op_prefix = f"opcode 0x{opcode:02X}: " if opcode is not None else ""
        detail = f" ({message})" if message is not None and message != "" else ""
        raise Sm2TimeoutError(f"{op_prefix}SMSTATUS_{name} (0x{code:02X}){detail}")
    if code in _DISCONNECT_STATUSES or code == 0x17:
        op_prefix = f"opcode 0x{opcode:02X}: " if opcode is not None else ""
        detail = f" ({message})" if message is not None and message != "" else ""
        raise Sm2DisconnectedError(f"{op_prefix}adapter unavailable (0x{code:02X}){detail}")
    raise Sm2StatusError(code, message, opcode=opcode)
