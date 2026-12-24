"""Bulk USB access through the vendor's Windows SmNdis driver.

This backend retains the existing Windows driver binding and uses the same
packet engine as PyUSB. It never installs or replaces drivers.
"""

from __future__ import annotations

import ctypes as ct
import logging
import re
from concurrent.futures import Future, ThreadPoolExecutor
from ctypes import wintypes
from typing import Protocol

from nulz_sm2.errors import Sm2DisconnectedError, Sm2ProtocolError, Sm2TimeoutError

# SM2 PID 0001, vendor driver v1.00.00.18. Both direct IOCTLs use the
# DeviceIoControl output buffer (MDL); lpInBuffer and nInBufferSize are zero.
_IOCTL_BULK_OUT = 0x222005
_IOCTL_BULK_IN = 0x22200A
_ERROR_IO_PENDING = 997
_ERROR_INSUFFICIENT_BUFFER = 122
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258
_INVALID_HANDLE = ct.c_void_p(-1).value
logger = logging.getLogger(__name__)

_SM2_LEGACY_LINK = re.compile(r"SmUsb[0-9]{3}", re.IGNORECASE)
_SM2_PID_LINK = re.compile(r"SmUsb_PID_0001_[0-9]{3}", re.IGNORECASE)


class _Overlapped(ct.Structure):
    _fields_ = (
        ("Internal", ct.c_size_t),
        ("InternalHigh", ct.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    )


class _PipeApi(Protocol):
    def device_names(self) -> list[str]: ...
    def open(self, name: str) -> int: ...
    def ioctl(self, handle: int, code: int, buffer: bytearray, timeout_ms: int) -> int: ...
    def close(self, handle: int) -> None: ...


class _Win32PipeApi:
    """Small Win32 binding, loaded only on Windows."""

    def __init__(self) -> None:
        # ctypes only exposes these functions on Windows. Resolve them lazily
        # so importing the shared packet engine remains portable.
        loader = getattr(ct, "WinDLL", None)
        last_error = getattr(ct, "get_last_error", None)
        win_error = getattr(ct, "WinError", None)
        if loader is None or last_error is None or win_error is None:
            raise Sm2DisconnectedError("SmNdis is available only on Windows")
        k = loader("kernel32", use_last_error=True)
        self._k = k
        self._last_error = last_error
        self._win_error = win_error
        k.QueryDosDeviceW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        k.QueryDosDeviceW.restype = wintypes.DWORD
        k.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ct.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateEventW.argtypes = [
            ct.c_void_p,
            wintypes.BOOL,
            wintypes.BOOL,
            wintypes.LPCWSTR,
        ]
        k.CreateEventW.restype = wintypes.HANDLE
        k.DeviceIoControl.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ct.c_void_p,
            wintypes.DWORD,
            ct.c_void_p,
            wintypes.DWORD,
            ct.POINTER(wintypes.DWORD),
            ct.POINTER(_Overlapped),
        ]
        k.DeviceIoControl.restype = wintypes.BOOL
        k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k.WaitForSingleObject.restype = wintypes.DWORD
        k.GetOverlappedResult.argtypes = [
            wintypes.HANDLE,
            ct.POINTER(_Overlapped),
            ct.POINTER(wintypes.DWORD),
            wintypes.BOOL,
        ]
        k.GetOverlappedResult.restype = wintypes.BOOL
        k.CancelIoEx.argtypes = [wintypes.HANDLE, ct.POINTER(_Overlapped)]
        k.CancelIoEx.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL

    def device_names(self) -> list[str]:
        size = 4096
        while size <= 262144:
            names = ct.create_unicode_buffer(size)
            length = self._k.QueryDosDeviceW(None, names, size)
            if length:
                return [name for name in "".join(names[:length]).split("\0") if name]
            error = self._last_error()
            if error != _ERROR_INSUFFICIENT_BUFFER:
                raise self._win_error(error)
            size *= 2
        raise Sm2DisconnectedError("Windows device namespace is too large to enumerate")

    def open(self, name: str) -> int:
        # GENERIC_READ | GENERIC_WRITE, exclusive access, OPEN_EXISTING,
        # FILE_FLAG_OVERLAPPED. Never share the live wire with another client.
        handle = self._k.CreateFileW(
            "\\\\.\\" + name,
            0xC0000000,
            0,
            None,
            3,
            0x40000000,
            None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            raise self._win_error(self._last_error())
        return int(handle)

    def ioctl(self, handle: int, code: int, buffer: bytearray, timeout_ms: int) -> int:
        event = self._k.CreateEventW(None, 1, 0, None)
        if event is None:
            raise self._win_error(self._last_error())
        overlapped = _Overlapped()
        overlapped.hEvent = event
        returned = wintypes.DWORD()
        data = (ct.c_ubyte * len(buffer)).from_buffer(buffer)
        try:
            if self._k.DeviceIoControl(
                handle,
                code,
                None,
                0,
                data,
                len(buffer),
                ct.byref(returned),
                ct.byref(overlapped),
            ):
                return int(returned.value)
            error = self._last_error()
            if error != _ERROR_IO_PENDING:
                raise self._win_error(error)
            wait = self._k.WaitForSingleObject(event, timeout_ms)
            if wait != _WAIT_OBJECT_0:
                wait_error = self._last_error()
                # The MDL and OVERLAPPED must stay alive until completion,
                # even on timeout. Do not issue another request meanwhile.
                self._k.CancelIoEx(handle, ct.byref(overlapped))
                self._k.GetOverlappedResult(
                    handle,
                    ct.byref(overlapped),
                    ct.byref(returned),
                    1,
                )
                if wait == _WAIT_TIMEOUT:
                    raise Sm2TimeoutError("SmNdis bulk transfer timed out")
                raise self._win_error(wait_error)
            if not self._k.GetOverlappedResult(
                handle,
                ct.byref(overlapped),
                ct.byref(returned),
                0,
            ):
                raise self._win_error(self._last_error())
            return int(returned.value)
        finally:
            self._k.CloseHandle(event)

    def close(self, handle: int) -> None:
        if not self._k.CloseHandle(handle):
            raise self._win_error(self._last_error())


def select_sm2_device_name(names: list[str]) -> str:
    """Prefer PID-specific links, and fail closed on ambiguous adapter counts."""
    specific = sorted({name for name in names if _SM2_PID_LINK.fullmatch(name)})
    legacy = sorted({name for name in names if _SM2_LEGACY_LINK.fullmatch(name)})
    candidates = specific or legacy
    if len(candidates) != 1:
        raise Sm2DisconnectedError(
            f"expected one SM2 SmNdis device link, found {len(candidates)}; "
            "disconnect other Scanmatik adapters or use a WinUSB-bound adapter"
        )
    return candidates[0]


class SmNdisUsbDevice:
    """Minimal bulk pipe interface for the shared SM2 packet transport."""

    def __init__(self, api: _PipeApi, handle: int) -> None:
        self._api = api
        self._handle: int | None = handle
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="smndis")

    @classmethod
    def open(cls, *, api: _PipeApi | None = None) -> SmNdisUsbDevice:
        backend = api if api is not None else _Win32PipeApi()
        try:
            name = select_sm2_device_name(backend.device_names())
            handle = backend.open(name)
        except OSError as exc:
            raise Sm2DisconnectedError(f"cannot open Windows Scanmatik USB driver: {exc}") from exc
        return cls(backend, handle)

    def _ioctl(self, code: int, buffer: bytearray, timeout: int | None) -> int:
        handle = self._handle
        if handle is None:
            raise Sm2DisconnectedError("SmNdis device is closed; reconnect the adapter")
        timeout_ms = max(1, timeout or 1000)
        future = self._executor.submit(self._api.ioctl, handle, code, buffer, timeout_ms)
        try:
            return future.result(timeout=timeout_ms / 1000)
        except TimeoutError as exc:
            # SmNdis can complete its IOCTL synchronously after a fixed driver
            # timeout (~10 s on v1.00.00.18). Never let the caller issue another
            # command while that request may still be touching the wire.
            self._handle = None

            def close_after_drain(_done: Future[int]) -> None:
                try:
                    self._api.close(handle)
                except OSError:
                    logger.exception("Failed to close drained SmNdis handle")

            future.add_done_callback(close_after_drain)
            self._executor.shutdown(wait=False, cancel_futures=True)
            raise Sm2DisconnectedError(
                "SmNdis missed the USB deadline; connection discarded while the driver "
                "drains its pending request. Reconnect once the driver releases the device."
            ) from exc
        except OSError as exc:
            # ERROR_SEM_TIMEOUT, ERROR_OPERATION_ABORTED after external cancellation
            # and ERROR_TIMEOUT translate to the packet engine's timeout type.
            if getattr(exc, "winerror", None) in (121, 995, 1460):
                raise Sm2TimeoutError(f"SmNdis bulk transfer timed out: {exc}") from exc
            if getattr(exc, "winerror", None) in (6, 1167, 31):
                raise Sm2DisconnectedError(f"SmNdis device disconnected: {exc}") from exc
            raise

    def write(self, endpoint: int, data: bytes, timeout: int | None = None) -> int:
        if endpoint != 0x02:
            raise Sm2ProtocolError(f"invalid SM2 Bulk OUT endpoint: {endpoint:#x}")
        # The vendor API signals success rather than a write byte count.
        self._ioctl(_IOCTL_BULK_OUT, bytearray(data), timeout)
        return len(data)

    def read(self, endpoint: int, size_or_buffer: int, timeout: int | None = None) -> bytes:
        if endpoint != 0x81 or size_or_buffer <= 0:
            raise Sm2ProtocolError("invalid SM2 Bulk IN endpoint or buffer size")
        buffer = bytearray(size_or_buffer)
        count = self._ioctl(_IOCTL_BULK_IN, buffer, timeout)
        if count == 0:
            raise Sm2TimeoutError("SmNdis Bulk IN returned no data")
        if not 0 <= count <= len(buffer):
            raise Sm2ProtocolError(f"invalid SmNdis byte count: {count}")
        return bytes(buffer[:count])

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            self._executor.shutdown(wait=True, cancel_futures=True)
            self._api.close(handle)
