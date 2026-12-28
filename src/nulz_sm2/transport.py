"""User-space USB transport and transaction engine for Scanmatik 2 Pro.

Implements direct macOS / Linux / Windows Bulk OUT / Bulk IN transfers for
``VID 0x20A2 / PID 0x0001`` without any kernel extension or DriverKit driver,
plus the SM2 half-duplex transaction loop with ``0xFE`` async event ingestion
and ``0xFC`` continuation.
"""

from __future__ import annotations

import array
import contextlib
import importlib
import logging
import struct
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import TYPE_CHECKING, Any

import usb.core
import usb.util
from usb.backend import libusb1

from nulz_sm2._usb_io import (
    PyUsbDevice,
    Sm2Transport,
    UsbDeviceLike,
    discover_bulk_endpoints,
    extract_usb_error_codes,
    is_idempotent_transaction,
    is_usb_disconnect_exc,
    is_usb_io_error_exc,
    is_usb_timeout_exc,
)
from nulz_sm2._usb_io import (
    select_usb_device as _select_usb_device,
)
from nulz_sm2.errors import (
    Sm2DisconnectedError,
    Sm2Error,
    Sm2InvalidParameterError,
    Sm2ProtocolError,
    Sm2TimeoutError,
    Sm2UsbIoError,
    raise_for_status,
)
from nulz_sm2.protocol import (
    DEFAULT_USB_CHUNK_SIZE,
    HEADER_SIZE,
    MAX_PAYLOAD_SIZE,
    SM2_USB_PID,
    SM2_USB_VID,
    AsyncEvents,
    FifoStatus,
    Opcode,
    Sm2CanFrame,
    decode_device_info,
    decode_packet_header,
    encode_packet,
    parse_async_events,
)
from nulz_sm2.win_ndis import SmNdisUsbDevice

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence

logger = logging.getLogger("nulz_sm2.transport")

_LIBUSB_SEARCH_PATHS: tuple[str, ...] = (
    "/opt/homebrew/lib/libusb-1.0.dylib",
    "/usr/local/lib/libusb-1.0.dylib",
)

# Default SM2 / SM2 Pro Full-Speed USB bulk endpoints verified from smndis.sys (FUN_1400063b8)
DEFAULT_EP_OUT = 0x02
DEFAULT_EP_IN = 0x81

_DEFAULT_PIPE_RECOVERY_RETRIES = 3
_DEFAULT_PIPE_RECOVERY_DELAY_S = 0.05
_STALE_DRAIN_MAX_CHUNKS = 8
_STALE_DRAIN_TIMEOUT_MS = 10


def resolve_libusb_backend() -> object:
    """Resolve a working ``pyusb`` ``libusb1`` backend on macOS/Linux/Windows."""
    # Prefer bundled libusb_package when available
    try:
        libusb_pkg = importlib.import_module("libusb_package")
        backend = libusb1.get_backend(find_library=libusb_pkg.find_library)
        if backend is not None:
            return backend
    except (ImportError, OSError, AttributeError, RuntimeError) as exc:
        logger.debug("libusb_package backend unavailable: %s", exc)

    backend = libusb1.get_backend()
    if backend is not None:
        return backend

    for candidate in _LIBUSB_SEARCH_PATHS:
        if Path(candidate).exists():
            backend = libusb1.get_backend(find_library=lambda _name, p=candidate: p)
            if backend is not None:
                return backend

    raise Sm2Error(
        "libusb-1.0 shared library not found; install `nulz-sm2[libusb]` "
        "(or on macOS `brew install libusb`, on Linux install `libusb-1.0`)"
    )


def find_sm2_usb_devices(
    *,
    vid: int = SM2_USB_VID,
    pid: int = SM2_USB_PID,
    backend: object = None,
) -> list[PyUsbDevice]:
    """Return all connected SM2 / SM2 Pro USB devices matching ``vid:pid``."""
    be = backend if backend is not None else resolve_libusb_backend()
    found = usb.core.find(find_all=True, idVendor=vid, idProduct=pid, backend=be)
    return list(found) if found is not None else []


def _claim_usb_device(dev: PyUsbDevice) -> tuple[int, int, int, int]:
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


class Sm2UsbTransport:
    """Native user-space ``libusb`` transport implementing the SM2 wire protocol."""

    def __init__(  # noqa: PLR0913
        self,
        usb_dev: UsbDeviceLike,
        *,
        ep_out: int = DEFAULT_EP_OUT,
        ep_in: int = DEFAULT_EP_IN,
        chunk_size: int = DEFAULT_USB_CHUNK_SIZE,
        interface_number: int | None = None,
        owns_device: bool = False,
        close_device: Callable[[], None] | None = None,
        discard_on_incomplete_exchange: bool = False,
        send_async_continue: bool = False,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._dev = usb_dev
        self._pyusb_dev: Any | None = usb_dev if isinstance(usb_dev, usb.core.Device) else None
        self.ep_out = int(ep_out)
        self.ep_in = int(ep_in)
        self.chunk_size = max(HEADER_SIZE, int(chunk_size))
        self._large_read_size = (
            (HEADER_SIZE + MAX_PAYLOAD_SIZE + self.chunk_size - 1) // self.chunk_size
        ) * self.chunk_size
        self._small_rx_buf: array.array[int] | None = (
            array.array("B", bytes(self.chunk_size)) if self._pyusb_dev is not None else None
        )
        self._large_rx_buf: array.array[int] | None = (
            array.array("B", bytes(self._large_read_size)) if self._pyusb_dev is not None else None
        )
        self._interface_number = interface_number
        self._owns_device = owns_device
        self._close_device = close_device
        self._discard_on_incomplete_exchange = discard_on_incomplete_exchange
        # Verified from sm2lib.dll FUN_10008000 / FUN_100076f0: over USB (PID 0x0001),
        # unsolicited 0xFE packets are followed directly by another Bulk IN read without
        # sending 0xFC; 0xFC continuation is only used on BT / Wi-Fi transports.
        self._send_async_continue = bool(send_async_continue)
        self._allow_large_can_shuttle_read = (
            not discard_on_incomplete_exchange
            and not self._send_async_continue
            and self.chunk_size == DEFAULT_USB_CHUNK_SIZE
        )
        self._rx_leftover = bytearray()
        self._recovering = False
        self._recovered_io_errors = 0
        self._clock = clock
        self._wall_clock = wall_clock
        self._sleep = sleep
        self._lock = threading.RLock()
        self._closed = False
        self._async_can_rx: tuple[deque[Sm2CanFrame], deque[Sm2CanFrame], deque[Sm2CanFrame]] = (
            deque(maxlen=4096),
            deque(maxlen=4096),
            deque(maxlen=4096),
        )
        self._async_suart_rx: deque[int] = deque(maxlen=16384)
        self.last_fifo_status: FifoStatus | None = None

    @property
    def recovered_io_errors(self) -> int:
        """Number of transient USB bulk I/O errors recovered via halt-clear + ``0x86`` ping."""
        return self._recovered_io_errors

    def set_can_shuttle_single_read(self, *, enabled: bool) -> None:
        """Enable or disable single-transfer Bulk IN reads for ``0x1C`` CAN shuttles."""
        with self._lock:
            self._allow_large_can_shuttle_read = (
                bool(enabled)
                and not self._discard_on_incomplete_exchange
                and not self._send_async_continue
                and self.chunk_size == DEFAULT_USB_CHUNK_SIZE
            )

    @classmethod
    def _open_windows_smndis_fallback(
        cls,
        dev: PyUsbDevice,
        exc: Sm2DisconnectedError,
    ) -> Sm2UsbTransport:
        # PyUSB maps LIBUSB_ERROR_NOT_SUPPORTED to NotImplementedError.
        # Other backends may preserve the original libusb error code.
        cause = exc.__cause__
        unsupported = isinstance(cause, NotImplementedError) or (
            getattr(cause, "backend_error_code", None) == -12
        )
        if sys.platform != "win32" or not unsupported:
            raise exc
        if (getattr(dev, "idVendor", None), getattr(dev, "idProduct", None)) != (
            SM2_USB_VID,
            SM2_USB_PID,
        ):
            raise exc
        # libusb can enumerate an SM2 bound to SmNdis but cannot open it.
        # The vendor control link is not mapped to libusb's bus/address;
        # never guess which device to open when multiple adapters exist.
        devices = find_sm2_usb_devices()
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
        device = SmNdisUsbDevice.open()
        logger.info("Opened SM2 via Windows SmNdis bulk transport")
        return cls(device, close_device=device.close, discard_on_incomplete_exchange=True)

    @classmethod
    def _open_claimed(
        cls,
        dev: PyUsbDevice,
        *,
        sync_ping: bool,
        ping_retries: int,
    ) -> Sm2UsbTransport:
        try:
            intf_num, ep_out, ep_in, chunk_size = _claim_usb_device(dev)
        except Sm2DisconnectedError as exc:
            transport = cls._open_windows_smndis_fallback(dev, exc)
        else:
            transport = cls(
                dev,
                ep_out=ep_out,
                ep_in=ep_in,
                chunk_size=chunk_size,
                interface_number=intf_num,
                owns_device=True,
            )
        if sync_ping:
            try:
                synced = transport.sync_on_open(retries=ping_retries)
            except BaseException:
                transport.close()
                raise
            if not synced:
                transport.close()
                raise Sm2DisconnectedError(
                    "SM2 Pro USB endpoints did not respond to 0x86 sync ping. "
                    "Ensure external 12V power is supplied on OBD pin 16 so the "
                    "application firmware boots."
                )
        return transport

    @classmethod
    def _open_by_device_info_serial(
        cls,
        devices: Sequence[PyUsbDevice],
        serial: str,
        *,
        ping_retries: int,
    ) -> Sm2UsbTransport:
        # SM2 Pro sets iSerialNumber=0 in its USB descriptor; its serial number is
        # exposed only via read-only opcode 0x83 (GET_DEVICE_INFO).
        for dev in devices:
            if getattr(dev, "iSerialNumber", 0):
                continue
            try:
                transport = cls._open_claimed(dev, sync_ping=True, ping_retries=ping_retries)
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
        sync_ping: bool = True,
        ping_retries: int = 3,
    ) -> Sm2UsbTransport:
        """Open a connected SM2 / SM2 Pro USB adapter via ``libusb``."""
        if (bus is None) != (address is None):
            raise Sm2InvalidParameterError("bus and address must both be specified together")
        devices = find_sm2_usb_devices(vid=vid, pid=pid)
        if not devices:
            raise Sm2DisconnectedError(
                f"no Scanmatik 2 / 2 Pro USB device found (VID=0x{vid:04X}, PID=0x{pid:04X}). "
                "Verify USB cable and 12V OBD power on pin 16."
            )

        try:
            selected = _select_usb_device(
                devices, index=index, serial=serial, bus=bus, address=address
            )
        except Sm2DisconnectedError:
            if serial is not None and bus is None and address is None:
                return cls._open_by_device_info_serial(devices, serial, ping_retries=ping_retries)
            raise

        return cls._open_claimed(selected, sync_ping=sync_ping, ping_retries=ping_retries)

    def _clear_halts(self) -> bool:
        clear_halt = getattr(self._dev, "clear_halt", None)
        if not callable(clear_halt):
            return True
        for ep in (self.ep_out, self.ep_in):
            try:
                clear_halt(ep)
            except (usb.core.USBError, OSError, NotImplementedError) as exc:
                if is_usb_disconnect_exc(exc):
                    return False
        return True

    def _drain_stale_in(self) -> bool:
        """Flush any residual bytes on Bulk IN after an interrupted USB exchange."""
        self._rx_leftover.clear()
        drain_size = (
            self._large_read_size if self._allow_large_can_shuttle_read else self.chunk_size
        )
        for _ in range(_STALE_DRAIN_MAX_CHUNKS):
            try:
                chunk = self._read_raw_chunk(drain_size, timeout_ms=_STALE_DRAIN_TIMEOUT_MS)
            except Sm2TimeoutError:
                return True
            except Sm2DisconnectedError:
                return False
            except Sm2Error:
                return True
            if not chunk:
                return True
        return True

    def _write_raw(self, data: bytes, *, timeout_ms: int) -> None:
        if self._closed:
            raise Sm2DisconnectedError("SM2 USB transport is closed")
        try:
            written = self._dev.write(self.ep_out, data, timeout=timeout_ms)
        except Sm2Error:
            raise
        except Exception as exc:
            if is_usb_timeout_exc(exc):
                raise Sm2TimeoutError(f"SM2 USB bulk OUT timed out ({len(data)} bytes)") from exc
            if is_usb_disconnect_exc(exc):
                raise Sm2DisconnectedError(
                    f"SM2 USB device disconnected during write: {exc}"
                ) from exc
            if is_usb_io_error_exc(exc):
                errno, backend_code = extract_usb_error_codes(exc)
                raise Sm2UsbIoError(
                    f"SM2 USB bulk OUT failed: {exc}",
                    errno=errno,
                    backend_error_code=backend_code,
                    recovered=False,
                ) from exc
            raise Sm2Error(f"SM2 USB bulk OUT failed: {exc}") from exc
        if written != len(data):
            raise Sm2ProtocolError(f"short SM2 USB write: wrote {written} of {len(data)} bytes")

    def _read_raw_chunk(self, size: int, *, timeout_ms: int) -> bytes:
        if self._closed:
            raise Sm2DisconnectedError("SM2 USB transport is closed")
        try:
            if self._pyusb_dev is not None:
                if size == self.chunk_size and self._small_rx_buf is not None:
                    count = int(
                        self._pyusb_dev.read(self.ep_in, self._small_rx_buf, timeout=timeout_ms)
                    )
                    return bytes(memoryview(self._small_rx_buf)[:count])
                if size == self._large_read_size and self._large_rx_buf is not None:
                    count = int(
                        self._pyusb_dev.read(self.ep_in, self._large_rx_buf, timeout=timeout_ms)
                    )
                    return bytes(memoryview(self._large_rx_buf)[:count])
            raw = self._dev.read(self.ep_in, size, timeout=timeout_ms)
        except Sm2Error:
            raise
        except Exception as exc:
            if is_usb_timeout_exc(exc):
                raise Sm2TimeoutError(f"SM2 USB bulk IN timed out (wanted {size} bytes)") from exc
            if is_usb_disconnect_exc(exc):
                raise Sm2DisconnectedError(
                    f"SM2 USB device disconnected during read: {exc}"
                ) from exc
            if is_usb_io_error_exc(exc):
                errno, backend_code = extract_usb_error_codes(exc)
                raise Sm2UsbIoError(
                    f"SM2 USB bulk IN failed: {exc}",
                    errno=errno,
                    backend_error_code=backend_code,
                    recovered=False,
                ) from exc
            raise Sm2Error(f"SM2 USB bulk IN failed: {exc}") from exc
        return bytes(raw)

    def _remaining_timeout_ms(self, deadline: float, context: str) -> int:
        rem_s = deadline - self._clock()
        if rem_s <= 0.0:
            raise Sm2TimeoutError(context)
        return max(1, int(rem_s * 1000))

    def _read_packet(
        self,
        *,
        deadline: float,
        initial_read_size: int | None = None,
    ) -> tuple[int, bytes]:
        """Read one framed packet using SM2's header-chunked bulk IN protocol (``FUN_10007600``)."""
        buf = bytearray(self._rx_leftover)
        self._rx_leftover.clear()
        if len(buf) < HEADER_SIZE:
            read_size = self.chunk_size if initial_read_size is None else initial_read_size
            first = self._read_raw_chunk(
                read_size,
                timeout_ms=self._remaining_timeout_ms(deadline, "SM2 USB packet read timed out"),
            )
            buf.extend(first)
        if len(buf) < HEADER_SIZE:
            raise Sm2ProtocolError(f"short SM2 USB reply chunk: {len(buf)} bytes")
        status, payload_len = decode_packet_header(bytes(buf[:HEADER_SIZE]))
        total_len = HEADER_SIZE + payload_len
        while len(buf) < total_len:
            remaining = total_len - len(buf)
            # Round Bulk IN reads up to a multiple of wMaxPacketSize to avoid
            # LIBUSB_ERROR_OVERFLOW on macOS/Linux if the device sends a full packet.
            aligned = ((remaining + self.chunk_size - 1) // self.chunk_size) * self.chunk_size
            chunk = self._read_raw_chunk(
                aligned,
                timeout_ms=self._remaining_timeout_ms(
                    deadline, f"SM2 USB packet continuation timed out ({remaining} bytes left)"
                ),
            )
            if not chunk:
                raise Sm2ProtocolError(
                    f"unexpected zero-length USB read while expecting {remaining} remaining bytes"
                )
            buf.extend(chunk)
        if len(buf) > total_len:
            self._rx_leftover.extend(buf[total_len:])
        return status, bytes(buf[HEADER_SIZE:total_len])

    def _ingest_async_payload(self, payload: bytes) -> AsyncEvents:
        events = parse_async_events(
            payload,
            timestamp_s=self._wall_clock(),
            monotonic_s=self._clock(),
        )
        for frame in events.can_frames:
            if 0 <= frame.bus_idx < 3:
                self._async_can_rx[frame.bus_idx].append(frame)
        if events.suart_words:
            self._async_suart_rx.extend(events.suart_words)
        if events.fifo_status is not None:
            self.last_fifo_status = events.fifo_status
        return events

    @contextlib.contextmanager
    def _exchange_guard(self) -> Generator[None]:
        # SmNdis has no verified in-place pipe recovery. A request can be
        # delivered before a Python-side deadline or framing failure even if
        # no individual IOCTL failed. Do not leave that session reusable.
        try:
            yield
        except Sm2Error as exc:
            if self._discard_on_incomplete_exchange:
                self.close()
                if not isinstance(exc, Sm2DisconnectedError):
                    raise Sm2DisconnectedError(
                        f"SM2 exchange incomplete; reconnect the adapter: {exc}"
                    ) from exc
            raise
        except BaseException:
            if self._discard_on_incomplete_exchange:
                self.close()
            raise

    def _transact_locked(
        self,
        op: int,
        req_frame: bytes,
        *,
        timeout_s: float,
    ) -> bytes:
        # CAN_SHUTTLE (0x1C) replies are always 24 + 16*B bytes (or 4-byte error),
        # which is never a multiple of 64 bytes on Full-Speed USB, so a single
        # Bulk IN read completes on the device's short packet without waiting for ZLP.
        use_large_read = op == Opcode.CAN_SHUTTLE and self._allow_large_can_shuttle_read
        initial_read_size = self._large_read_size if use_large_read else None
        with self._exchange_guard():
            deadline = self._clock() + max(0.001, float(timeout_s))
            self._write_raw(
                req_frame,
                timeout_ms=self._remaining_timeout_ms(
                    deadline, f"SM2 opcode 0x{op:02X} write timed out"
                ),
            )
            while True:
                status, resp_payload = self._read_packet(
                    deadline=deadline,
                    initial_read_size=initial_read_size,
                )
                if op == Opcode.ASYNC_POLL:
                    if status != Opcode.ASYNC_EVENT:
                        raise Sm2ProtocolError(
                            f"expected 0xFE reply to 0xFD poll, got status 0x{status:02X}"
                        )
                    if not resp_payload:
                        return b""
                    self._ingest_async_payload(resp_payload)
                    self._write_raw(
                        encode_packet(Opcode.ASYNC_POLL, b""),
                        timeout_ms=self._remaining_timeout_ms(
                            deadline, "SM2 0xFD async poll timed out"
                        ),
                    )
                    continue

                if status == Opcode.ASYNC_EVENT:
                    if resp_payload:
                        self._ingest_async_payload(resp_payload)
                    if self._send_async_continue:
                        self._write_raw(
                            encode_packet(Opcode.ASYNC_CONTINUE, b""),
                            timeout_ms=self._remaining_timeout_ms(
                                deadline, f"SM2 opcode 0x{op:02X} async continue timed out"
                            ),
                        )
                    continue

                break

        # A complete adapter status reply (including ECU timeout) is not a
        # transport failure: the transaction boundary is known.
        raise_for_status(status, opcode=op)
        return resp_payload

    def recover_pipe(
        self,
        *,
        retries: int = _DEFAULT_PIPE_RECOVERY_RETRIES,
        retry_delay_s: float = _DEFAULT_PIPE_RECOVERY_DELAY_S,
    ) -> bool:
        """Clear USB bulk endpoint halts, flush stale IN bytes, and verify ``0x86`` echo."""
        with self._lock:
            if self._closed or self._discard_on_incomplete_exchange or self._recovering:
                return False
            self._recovering = True
            try:
                attempts = max(1, int(retries))
                for attempt in range(attempts):
                    self._rx_leftover.clear()
                    if not self._clear_halts() or not self._drain_stale_in():
                        return False
                    tick = (int(self._clock() * 1000) + attempt + 1) & 0xFFFFFFFF
                    token = struct.pack(">I", tick)
                    try:
                        reply = self._transact_locked(
                            Opcode.ECHO,
                            encode_packet(Opcode.ECHO, token),
                            timeout_s=0.3,
                        )
                    except Sm2DisconnectedError:
                        return False
                    except Sm2Error:
                        reply = b""
                    if reply == token:
                        self._recovered_io_errors += 1
                        logger.warning(
                            "Recovered SM2 USB bulk pipe after transient I/O error (attempt %d/%d)",
                            attempt + 1,
                            attempts,
                        )
                        return True
                    if attempt + 1 < attempts and retry_delay_s > 0.0:
                        self._sleep(retry_delay_s)
                return False
            finally:
                self._recovering = False

    def transact(
        self,
        opcode: int,
        payload: bytes = b"",
        *,
        timeout_s: float = 2.0,
    ) -> bytes:
        """Execute one synchronous SM2 command transaction (``FUN_1000a440``)."""
        op = int(opcode) & 0xFF
        if op in (Opcode.ASYNC_CONTINUE, Opcode.ASYNC_EVENT):
            raise Sm2InvalidParameterError(f"reserved opcode 0x{op:02X} cannot be sent directly")

        req_frame = encode_packet(op, payload)

        with self._lock:
            try:
                return self._transact_locked(op, req_frame, timeout_s=timeout_s)
            except Sm2UsbIoError as exc:
                if self._discard_on_incomplete_exchange or self._recovering:
                    raise
                if not self.recover_pipe():
                    raise Sm2DisconnectedError(
                        f"{exc}. USB pipe recovery failed; verify the USB cable and "
                        "12V OBD power on pin 16, then reconnect the adapter."
                    ) from exc
                if is_idempotent_transaction(op, payload):
                    try:
                        return self._transact_locked(op, req_frame, timeout_s=timeout_s)
                    except Sm2UsbIoError as retry_exc:
                        raise Sm2UsbIoError(
                            f"{retry_exc} (retry failed after USB pipe recovery)",
                            errno=retry_exc.errno,
                            backend_error_code=retry_exc.backend_error_code,
                            recovered=False,
                        ) from retry_exc
                raise Sm2UsbIoError(
                    f"{exc} (USB pipe recovered; command was not automatically retried)",
                    errno=exc.errno,
                    backend_error_code=exc.backend_error_code,
                    recovered=True,
                ) from exc

    def poll_async_events(self, *, timeout_s: float = 0.5) -> AsyncEvents:
        """Drain queued async events from the adapter using ``0xFD``."""
        merged = AsyncEvents()
        with self._lock, self._exchange_guard():
            deadline = self._clock() + max(0.001, float(timeout_s))
            while True:
                self._write_raw(
                    encode_packet(Opcode.ASYNC_POLL, b""),
                    timeout_ms=self._remaining_timeout_ms(
                        deadline, "SM2 0xFD async poll timed out"
                    ),
                )
                status, resp_payload = self._read_packet(deadline=deadline)
                if status != Opcode.ASYNC_EVENT:
                    raise Sm2ProtocolError(
                        f"expected 0xFE reply to 0xFD poll, got status 0x{status:02X}"
                    )
                if not resp_payload:
                    break
                ev = self._ingest_async_payload(resp_payload)
                merged.can_frames.extend(ev.can_frames)
                merged.suart_words.extend(ev.suart_words)
                merged.j1850_frames.extend(ev.j1850_frames)
                if ev.fifo_status is not None:
                    merged.fifo_status = ev.fifo_status
        return merged

    def ping(self, token: bytes | None = None, *, timeout_s: float = 1.0) -> bool:
        """Send an ``0x86`` echo probe and verify the payload echoes identically."""
        if token is None:
            tick = int(self._clock() * 1000) & 0xFFFFFFFF
            token = struct.pack(">I", tick)
        with self._lock:
            try:
                reply = self._transact_locked(
                    Opcode.ECHO,
                    encode_packet(Opcode.ECHO, token),
                    timeout_s=timeout_s,
                )
            except Sm2Error:
                return False
            if reply != token:
                if self._discard_on_incomplete_exchange:
                    self.close()
                return False
            return True

    def sync_on_open(self, *, retries: int = 3, retry_delay_s: float = 0.3) -> bool:
        """Synchronize the bulk pipe on open via ``0x86`` echo + halt clear (``FUN_100076f0``)."""
        for attempt in range(max(1, int(retries))):
            if self.ping(timeout_s=0.5):
                return True
            if self._closed:
                return False
            self._rx_leftover.clear()
            if not self._clear_halts():
                return False
            if attempt + 1 < retries:
                self._sleep(retry_delay_s)
        return False

    def drain_can_rx(self, bus_idx: int, *, max_frames: int | None = None) -> list[Sm2CanFrame]:
        """Pop buffered async CAN RX frames received via ``0xFE`` for ``bus_idx``."""
        with self._lock:
            q = self._async_can_rx[bus_idx]
            out: list[Sm2CanFrame] = []
            while q and (max_frames is None or len(out) < max_frames):
                out.append(q.popleft())
            return out

    def drain_suart_rx(self, *, max_words: int | None = None) -> list[int]:
        """Pop buffered async SUART RX words received via ``0xFE``."""
        with self._lock:
            q = self._async_suart_rx
            out: list[int] = []
            while q and (max_words is None or len(out) < max_words):
                out.append(q.popleft())
            return out

    def clear_rx_queues(self, *, can_buses: tuple[int, ...] = (), suart: bool = False) -> None:
        with self._lock:
            for bus_idx in can_buses:
                if 0 <= bus_idx < 3:
                    self._async_can_rx[bus_idx].clear()
            if suart:
                self._async_suart_rx.clear()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._close_device is not None:
                self._close_device()
            if self._owns_device:
                with contextlib.suppress(usb.core.USBError, OSError, NotImplementedError):
                    if self._interface_number is not None:
                        with contextlib.suppress(usb.core.USBError, OSError, NotImplementedError):
                            usb.util.release_interface(self._dev, self._interface_number)
                    usb.util.dispose_resources(self._dev)


__all__ = [
    "DEFAULT_EP_IN",
    "DEFAULT_EP_OUT",
    "PyUsbDevice",
    "Sm2Transport",
    "Sm2UsbTransport",
    "UsbDeviceLike",
    "find_sm2_usb_devices",
    "resolve_libusb_backend",
]
