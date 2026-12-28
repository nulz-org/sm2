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
from usb.backend import libusb1

from nulz_sm2._usb_io import (
    PyUsbDevice,
    Sm2Transport,
    UsbDeviceLike,
    drain_deque,
    is_idempotent_transaction,
    is_usb_disconnect_exc,
    open_by_device_info_serial,
    open_windows_smndis_device,
    release_usb_device,
    translate_usb_error,
)
from nulz_sm2._usb_io import (
    claim_usb_device as _claim_usb_device,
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
    SmStatus,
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
    decode_packet_header,
    encode_packet,
    parse_async_events,
)
from nulz_sm2.win_ndis import SmNdisUsbDevice

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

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
DEFAULT_PIPE_RECOVERY_BUDGET_S = 0.8
_STALE_DRAIN_MAX_CHUNKS = 16
_STALE_DRAIN_TIMEOUT_MS = 10
_STALE_DRAIN_DEADLINE_STRIDE = 8
_USB_RECOVERY_FAILED_MSG = (
    "USB pipe recovery failed; verify the USB cable and "
    "12V OBD power on pin 16, then reconnect the adapter."
)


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
        pipe_recovery_budget_s: float = DEFAULT_PIPE_RECOVERY_BUDGET_S,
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
        self._pipe_recovery_budget_s = max(0.05, float(pipe_recovery_budget_s))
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

    @property
    def pipe_recovery_budget_s(self) -> float:
        """Maximum wall-time budget for one USB pipe recovery cycle."""
        return self._pipe_recovery_budget_s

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
    def _open_claimed(
        cls,
        dev: PyUsbDevice,
        *,
        sync_ping: bool,
        ping_retries: int,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> Sm2UsbTransport:
        try:
            intf_num, ep_out, ep_in, chunk_size = _claim_usb_device(dev)
        except Sm2DisconnectedError as exc:
            device = open_windows_smndis_device(
                dev,
                exc,
                platform=sys.platform,
                find_devices=find_sm2_usb_devices,
                open_smndis=SmNdisUsbDevice.open,
            )
            logger.info("Opened SM2 via Windows SmNdis bulk transport")
            transport = cls(
                device,
                close_device=device.close,
                discard_on_incomplete_exchange=True,
                clock=clock,
                wall_clock=wall_clock,
            )
        else:
            transport = cls(
                dev,
                ep_out=ep_out,
                ep_in=ep_in,
                chunk_size=chunk_size,
                interface_number=intf_num,
                owns_device=True,
                clock=clock,
                wall_clock=wall_clock,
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
        clock: Callable[[], float] | None = None,
        wall_clock: Callable[[], float] | None = None,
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

        eff_clock = time.monotonic if clock is None else clock
        eff_wall = time.time if wall_clock is None else wall_clock
        try:
            selected = _select_usb_device(
                devices, index=index, serial=serial, bus=bus, address=address
            )
        except Sm2DisconnectedError:
            if serial is not None and bus is None and address is None:
                return open_by_device_info_serial(
                    devices,
                    serial,
                    open_claimed=lambda d: cls._open_claimed(
                        d,
                        sync_ping=True,
                        ping_retries=ping_retries,
                        clock=eff_clock,
                        wall_clock=eff_wall,
                    ),
                )
            raise

        return cls._open_claimed(
            selected,
            sync_ping=sync_ping,
            ping_retries=ping_retries,
            clock=eff_clock,
            wall_clock=eff_wall,
        )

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

    def _drain_timeout_ms(self, deadline: float | None, now: float | None = None) -> int | None:
        if deadline is None:
            return _STALE_DRAIN_TIMEOUT_MS
        rem_s = deadline - (self._clock() if now is None else now)
        if rem_s <= 0.0:
            return None
        return min(_STALE_DRAIN_TIMEOUT_MS, max(1, int(rem_s * 1000)))

    def _drain_stale_in(self, *, deadline: float | None = None, now: float | None = None) -> bool:
        """Flush any residual bytes on Bulk IN after an interrupted USB exchange."""
        self._rx_leftover.clear()
        drain_size = (
            self._large_read_size if self._allow_large_can_shuttle_read else self.chunk_size
        )
        max_chunks = max(
            _STALE_DRAIN_MAX_CHUNKS,
            (HEADER_SIZE + MAX_PAYLOAD_SIZE + drain_size - 1) // drain_size + 1,
        )
        timeout_ms = self._drain_timeout_ms(deadline, now)
        if timeout_ms is None:
            return False
        for idx in range(max_chunks):
            if idx > 0 and idx % _STALE_DRAIN_DEADLINE_STRIDE == 0:
                timeout_ms = self._drain_timeout_ms(deadline)
                if timeout_ms is None:
                    return False
            try:
                chunk = self._read_raw_chunk(drain_size, timeout_ms=timeout_ms)
            except Sm2DisconnectedError:
                return False
            except Sm2Error:
                break
            if not chunk:
                break
        return True

    def _write_raw(self, data: bytes, *, timeout_ms: int) -> None:
        if self._closed:
            raise Sm2DisconnectedError("SM2 USB transport is closed")
        try:
            written = self._dev.write(self.ep_out, data, timeout=timeout_ms)
        except Sm2Error:
            raise
        except Exception as exc:
            raise translate_usb_error(exc, is_write=True, size=len(data)) from exc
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
            raise translate_usb_error(exc, is_write=False, size=size) from exc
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

    def _exchange_locked(
        self,
        op: int,
        req_frame: bytes,
        *,
        timeout_s: float,
    ) -> tuple[int, bytes]:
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
                        return SmStatus.SUCCESS, b""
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

                return status, resp_payload

    def _transact_locked(
        self,
        op: int,
        req_frame: bytes,
        *,
        timeout_s: float,
    ) -> bytes:
        status, resp_payload = self._exchange_locked(op, req_frame, timeout_s=timeout_s)
        # A complete adapter status reply (including ECU timeout) is not a
        # transport failure: the transaction boundary is known.
        raise_for_status(status, opcode=op)
        return resp_payload

    def _probe_pipe_recovery(self, attempt: int, deadline: float, now: float) -> bool | None:
        """Run one halt-clear -> stale-drain -> ``0x86`` echo recovery probe.

        Returns ``True`` on echo match, ``False`` on fatal/expired state, or ``None`` to retry.
        """
        self._rx_leftover.clear()
        if not self._clear_halts() or not self._drain_stale_in(deadline=deadline, now=now):
            return False
        now = self._clock()
        rem_s = deadline - now
        if rem_s <= 0.0:
            return False
        tick = (int(now * 1000) + attempt + 1) & 0xFFFFFFFF
        token = struct.pack(">I", tick)
        try:
            reply = self._transact_locked(
                Opcode.ECHO,
                encode_packet(Opcode.ECHO, token),
                timeout_s=min(0.3, rem_s),
            )
        except Sm2DisconnectedError:
            return False
        except Sm2Error:
            return None
        return True if reply == token else None

    def _recover_pipe_locked(
        self,
        *,
        retries: int = _DEFAULT_PIPE_RECOVERY_RETRIES,
        retry_delay_s: float = _DEFAULT_PIPE_RECOVERY_DELAY_S,
        budget_s: float | None = None,
        count_io_recovery: bool = True,
        reason: str = "I/O error",
    ) -> bool:
        if self._closed or self._discard_on_incomplete_exchange or self._recovering:
            return False
        self._recovering = True
        try:
            eff_budget = self._pipe_recovery_budget_s if budget_s is None else float(budget_s)
            now = self._clock()
            deadline = now + max(0.05, eff_budget)
            attempts = max(1, int(retries))
            for attempt in range(attempts):
                if attempt > 0:
                    now = self._clock()
                if now >= deadline:
                    break
                outcome = self._probe_pipe_recovery(attempt, deadline, now)
                if outcome is True:
                    if count_io_recovery:
                        self._recovered_io_errors += 1
                    logger.warning(
                        "Recovered SM2 USB bulk pipe after transient %s (attempt %d/%d)",
                        reason,
                        attempt + 1,
                        attempts,
                    )
                    return True
                if outcome is False:
                    break
                if attempt + 1 < attempts and retry_delay_s > 0.0:
                    rem_sleep = deadline - self._clock()
                    if rem_sleep <= 0.0:
                        break
                    self._sleep(min(retry_delay_s, rem_sleep))
            return False
        finally:
            self._recovering = False

    def recover_pipe(
        self,
        *,
        retries: int = _DEFAULT_PIPE_RECOVERY_RETRIES,
        retry_delay_s: float = _DEFAULT_PIPE_RECOVERY_DELAY_S,
        budget_s: float | None = None,
    ) -> bool:
        """Clear USB bulk endpoint halts, flush stale IN bytes, and verify ``0x86`` echo."""
        with self._lock:
            return self._recover_pipe_locked(
                retries=retries, retry_delay_s=retry_delay_s, budget_s=budget_s
            )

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
            can_retry = is_idempotent_transaction(op, payload)
            recovery_remaining_s = self._pipe_recovery_budget_s
            retrying = False
            while True:
                try:
                    status, resp_payload = self._exchange_locked(op, req_frame, timeout_s=timeout_s)
                    break
                except Sm2UsbIoError as exc:
                    if self._discard_on_incomplete_exchange or self._recovering:
                        raise
                    rec_start = self._clock()
                    ok = self._recover_pipe_locked(budget_s=max(0.05, recovery_remaining_s))
                    recovery_remaining_s = max(
                        0.0, recovery_remaining_s - (self._clock() - rec_start)
                    )
                    if not ok:
                        raise Sm2DisconnectedError(f"{exc}. {_USB_RECOVERY_FAILED_MSG}") from exc
                    if can_retry and not retrying:
                        retrying = True
                        continue
                    detail = (
                        f"{exc} (retry failed; USB pipe recovered)"
                        if retrying
                        else f"{exc} (USB pipe recovered; command was not automatically retried)"
                    )
                    raise Sm2UsbIoError(
                        detail,
                        errno=exc.errno,
                        backend_error_code=exc.backend_error_code,
                        recovered=True,
                    ) from exc
                except Sm2TimeoutError as exc:
                    if self._discard_on_incomplete_exchange or self._recovering:
                        raise
                    if not self._recover_pipe_locked(
                        count_io_recovery=False,
                        reason="timeout",
                        budget_s=max(0.05, recovery_remaining_s),
                    ):
                        raise Sm2DisconnectedError(f"{exc}. {_USB_RECOVERY_FAILED_MSG}") from exc
                    raise
            raise_for_status(status, opcode=op)
            return resp_payload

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
            return drain_deque(self._async_can_rx[bus_idx], max_frames)

    def drain_suart_rx(self, *, max_words: int | None = None) -> list[int]:
        """Pop buffered async SUART RX words received via ``0xFE``."""
        with self._lock:
            return drain_deque(self._async_suart_rx, max_words)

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
                release_usb_device(self._dev, self._interface_number)


__all__ = [
    "DEFAULT_EP_IN",
    "DEFAULT_EP_OUT",
    "DEFAULT_PIPE_RECOVERY_BUDGET_S",
    "PyUsbDevice",
    "Sm2Transport",
    "Sm2UsbTransport",
    "UsbDeviceLike",
    "find_sm2_usb_devices",
    "resolve_libusb_backend",
]
