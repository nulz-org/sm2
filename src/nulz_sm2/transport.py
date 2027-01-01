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
from typing import TYPE_CHECKING, Literal

import usb.core
from usb.backend import libusb1

from nulz_sm2._usb_io import (
    PyUsbDevice,
    Sm2Transport,
    UsbDeviceLike,
    drain_deque,
    exchange_sm2_packet,
    is_idempotent_transaction,
    open_by_device_info_serial,
    open_windows_smndis_device,
    poll_sm2_async_events,
    read_framed_packet,
    read_usb_bulk,
    release_usb_device,
    write_usb_bulk,
)
from nulz_sm2._usb_io import (
    claim_usb_device as _claim_usb_device,
)
from nulz_sm2._usb_io import (
    select_usb_device as _select_usb_device,
)
from nulz_sm2._usb_recovery import (
    RESET_REENUM_POLL_S,
    UsbDeviceBinding,
    UsbRediscovery,
    clear_usb_endpoint_halts,
    drain_stale_bulk_in,
    execute_with_pipe_recovery,
    make_usb_rediscovery,
    reset_usb_device,
    run_open_sync,
    run_pipe_recovery_loop,
)
from nulz_sm2.errors import (
    Sm2DisconnectedError,
    Sm2Error,
    Sm2InvalidParameterError,
    Sm2TimeoutError,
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
_OPEN_PING_TIMEOUT_S = 0.5
_OPEN_STALE_DRAIN_BUDGET_S = 0.25
_BUILTIN_SLEEP = time.sleep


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
        rediscovery: UsbRediscovery | None = None,
        discard_on_incomplete_exchange: bool = False,
        send_async_continue: bool = False,
        pipe_recovery_budget_s: float = DEFAULT_PIPE_RECOVERY_BUDGET_S,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._close_device = close_device
        self._rediscovery = rediscovery
        self._discard_on_incomplete_exchange = discard_on_incomplete_exchange
        # Verified from sm2lib.dll FUN_10008000 / FUN_100076f0: over USB (PID 0x0001),
        # unsolicited 0xFE packets are followed directly by another Bulk IN read without
        # sending 0xFC; 0xFC continuation is only used on BT / Wi-Fi transports.
        self._send_async_continue = bool(send_async_continue)
        self._apply_usb_binding_locked(
            UsbDeviceBinding(
                dev=usb_dev,
                ep_out=ep_out,
                ep_in=ep_in,
                chunk_size=chunk_size,
                interface_number=interface_number,
                owns_device=owns_device,
            )
        )
        self._rx_leftover = bytearray()
        self._recovering = False
        self._recovered_io_errors = 0
        self._pipe_recovery_budget_s = max(0.05, float(pipe_recovery_budget_s))
        self._clock = clock
        self._wall_clock = wall_clock
        self._custom_sleep = sleep
        self._lock = threading.RLock()
        self._closing = threading.Event()
        self._closed = False
        self._async_can_rx: tuple[deque[Sm2CanFrame], deque[Sm2CanFrame], deque[Sm2CanFrame]] = (
            deque(maxlen=4096),
            deque(maxlen=4096),
            deque(maxlen=4096),
        )
        self._async_suart_rx: deque[int] = deque(maxlen=16384)
        self.last_fifo_status: FifoStatus | None = None

    def _apply_usb_binding_locked(self, binding: UsbDeviceBinding) -> None:
        self._dev = binding.dev
        self._pyusb_dev: usb.core.Device | None = (
            binding.dev if isinstance(binding.dev, usb.core.Device) else None
        )
        self.ep_out = int(binding.ep_out)
        self.ep_in = int(binding.ep_in)
        self.chunk_size = max(HEADER_SIZE, int(binding.chunk_size))
        self._large_read_size = (
            (HEADER_SIZE + MAX_PAYLOAD_SIZE + self.chunk_size - 1) // self.chunk_size
        ) * self.chunk_size
        self._small_rx_buf: array.array[int] | None = (
            array.array("B", bytes(self.chunk_size)) if self._pyusb_dev is not None else None
        )
        self._large_rx_buf: array.array[int] | None = (
            array.array("B", bytes(self._large_read_size)) if self._pyusb_dev is not None else None
        )
        self._interface_number = binding.interface_number
        self._owns_device = binding.owns_device
        self._allow_large_can_shuttle_read = (
            not self._discard_on_incomplete_exchange
            and not self._send_async_continue
            and self.chunk_size == DEFAULT_USB_CHUNK_SIZE
        )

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

    def _is_closing(self) -> bool:
        return self._closed or self._closing.is_set()

    def _wait_or_sleep(self, delay_s: float) -> None:
        if self._custom_sleep is not None:
            self._custom_sleep(delay_s)
        elif time.sleep is _BUILTIN_SLEEP:
            self._closing.wait(delay_s)
        else:
            time.sleep(delay_s)

    @classmethod
    def _open_claimed(  # noqa: PLR0913
        cls,
        dev: PyUsbDevice,
        *,
        sync_ping: bool,
        ping_retries: int,
        allow_reset: bool = True,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        rediscovery: UsbRediscovery | None = None,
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
                rediscovery=rediscovery,
                clock=clock,
                wall_clock=wall_clock,
            )
        if sync_ping:
            try:
                synced = (
                    transport.sync_on_open(retries=ping_retries)
                    if allow_reset
                    else transport.sync_on_open(retries=ping_retries, allow_reset=False)
                )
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
        rediscovery = make_usb_rediscovery(
            lambda: find_sm2_usb_devices(vid=vid, pid=pid),
            initial_devices=devices,
        )

        def _open_one(
            dev: PyUsbDevice, *, do_sync_ping: bool, allow_reset: bool = True
        ) -> Sm2UsbTransport:
            return cls._open_claimed(
                dev,
                sync_ping=do_sync_ping,
                ping_retries=ping_retries,
                allow_reset=allow_reset,
                clock=eff_clock,
                wall_clock=eff_wall,
                rediscovery=rediscovery,
            )

        try:
            selected = _select_usb_device(
                devices, index=index, serial=serial, bus=bus, address=address
            )
        except Sm2DisconnectedError:
            if serial is not None and bus is None and address is None:
                return open_by_device_info_serial(
                    devices,
                    serial,
                    open_claimed=lambda d, allow_reset: _open_one(
                        d, do_sync_ping=True, allow_reset=allow_reset
                    ),
                )
            raise

        return _open_one(selected, do_sync_ping=sync_ping)

    def _clear_halts(self) -> bool:
        return clear_usb_endpoint_halts(self._dev, self.ep_out, self.ep_in)

    def _drain_stale_in_status(
        self,
        *,
        deadline: float | None = None,
        now: float | None = None,
    ) -> Literal["ok", "budget_exceeded", "disconnected"]:
        self._rx_leftover.clear()
        drain_size = (
            self._large_read_size if self._allow_large_can_shuttle_read else self.chunk_size
        )
        return drain_stale_bulk_in(
            lambda size, timeout_ms: self._read_raw_chunk(size, timeout_ms=timeout_ms),
            drain_size=drain_size,
            clock=self._clock,
            deadline=deadline,
            now=now,
        )

    def _write_raw(self, data: bytes, *, timeout_ms: int) -> None:
        if self._closed:
            raise Sm2DisconnectedError("SM2 USB transport is closed")
        write_usb_bulk(self._dev, self.ep_out, data, timeout_ms=timeout_ms)

    def _read_raw_chunk(self, size: int, *, timeout_ms: int) -> bytes:
        if self._closed:
            raise Sm2DisconnectedError("SM2 USB transport is closed")
        return read_usb_bulk(
            self._dev,
            self._pyusb_dev,
            self.ep_in,
            size,
            timeout_ms=timeout_ms,
            small_buf=self._small_rx_buf,
            large_buf=self._large_rx_buf,
        )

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
        return read_framed_packet(
            self._rx_leftover,
            chunk_size=self.chunk_size,
            initial_read_size=initial_read_size,
            read_chunk=lambda size, timeout_ms: self._read_raw_chunk(size, timeout_ms=timeout_ms),
            remaining_timeout_ms=lambda context: self._remaining_timeout_ms(deadline, context),
        )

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
            return exchange_sm2_packet(
                op,
                req_frame,
                send_async_continue=self._send_async_continue,
                write_raw=lambda data, timeout_ms: self._write_raw(data, timeout_ms=timeout_ms),
                read_packet=lambda: self._read_packet(
                    deadline=deadline, initial_read_size=initial_read_size
                ),
                ingest_async=self._ingest_async_payload,
                remaining_timeout_ms=lambda context: self._remaining_timeout_ms(deadline, context),
            )

    def _probe_pipe_recovery(self, attempt: int, deadline: float, now: float) -> bool | None:
        """Run one halt-clear -> stale-drain -> ``0x86`` echo recovery probe.

        Returns ``True`` on echo match, ``False`` on fatal/expired state, or ``None`` to retry.
        """
        self._rx_leftover.clear()
        if (
            not self._clear_halts()
            or self._drain_stale_in_status(deadline=deadline, now=now) != "ok"
        ):
            return False
        now = self._clock()
        rem_s = deadline - now
        if rem_s <= 0.0:
            return False
        tick = (int(now * 1000) + attempt + 1) & 0xFFFFFFFF
        outcome = self._ping_once_locked(struct.pack(">I", tick), timeout_s=min(0.3, rem_s))
        if outcome == "ok":
            return True
        return False if outcome == "disconnected" else None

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
            attempts = max(1, int(retries))
            succeeded_attempt = run_pipe_recovery_loop(
                retries=attempts,
                retry_delay_s=retry_delay_s,
                budget_s=eff_budget,
                clock=self._clock,
                sleep=self._wait_or_sleep,
                probe=self._probe_pipe_recovery,
            )
            if succeeded_attempt is None:
                return False
            if count_io_recovery:
                self._recovered_io_errors += 1
            logger.warning(
                "Recovered SM2 USB bulk pipe after transient %s (attempt %d/%d)",
                reason,
                succeeded_attempt,
                attempts,
            )
            return True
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
            status, resp_payload = execute_with_pipe_recovery(
                can_retry=is_idempotent_transaction(op, payload),
                allow_recovery=not self._discard_on_incomplete_exchange and not self._recovering,
                recovery_budget_s=self._pipe_recovery_budget_s,
                clock=self._clock,
                exchange=lambda: self._exchange_locked(op, req_frame, timeout_s=timeout_s),
                recover_pipe=self._recover_pipe_locked,
            )
            raise_for_status(status, opcode=op)
            return resp_payload

    def poll_async_events(self, *, timeout_s: float = 0.5) -> AsyncEvents:
        """Drain queued async events from the adapter using ``0xFD``."""
        with self._lock, self._exchange_guard():
            deadline = self._clock() + max(0.001, float(timeout_s))
            return poll_sm2_async_events(
                write_raw=lambda data, timeout_ms: self._write_raw(data, timeout_ms=timeout_ms),
                read_packet=lambda: self._read_packet(deadline=deadline),
                ingest_async=self._ingest_async_payload,
                remaining_timeout_ms=lambda context: self._remaining_timeout_ms(deadline, context),
            )

    def _ping_once_locked(
        self,
        token: bytes,
        *,
        timeout_s: float,
    ) -> Literal["ok", "retry", "disconnected"]:
        try:
            status, reply = self._exchange_locked(
                Opcode.ECHO,
                encode_packet(Opcode.ECHO, token),
                timeout_s=timeout_s,
            )
        except Sm2DisconnectedError:
            return "disconnected"
        except Sm2Error:
            return "retry"
        if status != SmStatus.SUCCESS or reply != token:
            if self._discard_on_incomplete_exchange:
                self.close()
                return "disconnected"
            return "retry"
        return "ok"

    def ping(self, token: bytes | None = None, *, timeout_s: float = 1.0) -> bool:
        """Send an ``0x86`` echo probe and verify the payload echoes identically."""
        if token is None:
            tick = int(self._clock() * 1000) & 0xFFFFFFFF
            token = struct.pack(">I", tick)
        with self._lock:
            return self._ping_once_locked(token, timeout_s=timeout_s) == "ok"

    def _clear_open_state_locked(self, *, clear_leftover: bool = True) -> None:
        if clear_leftover:
            self._rx_leftover.clear()
        for queue in self._async_can_rx:
            queue.clear()
        self._async_suart_rx.clear()
        self.last_fifo_status = None

    def _mark_interface_released(self) -> None:
        self._interface_number = None

    def _mark_device_disposed(self) -> None:
        self._interface_number = None
        self._owns_device = False

    def _reset_device_on_open_locked(
        self,
        *,
        settle_delay_s: float,
    ) -> Literal["reset", "unsupported", "failed"]:
        if self._is_closing() or self._discard_on_incomplete_exchange:
            return "failed"
        was_owned = self._owns_device
        poll_delay_s = min(RESET_REENUM_POLL_S, settle_delay_s) if settle_delay_s > 0.0 else 0.0
        try:
            result = reset_usb_device(
                UsbDeviceBinding(
                    dev=self._dev,
                    ep_out=self.ep_out,
                    ep_in=self.ep_in,
                    chunk_size=self.chunk_size,
                    interface_number=self._interface_number,
                    owns_device=self._owns_device,
                ),
                claim_device=_claim_usb_device,
                rediscovery=self._rediscovery,
                clock=self._clock,
                sleep=self._wait_or_sleep,
                is_closed=self._is_closing,
                on_interface_released=self._mark_interface_released,
                on_device_disposed=self._mark_device_disposed,
                poll_delay_s=poll_delay_s,
            )
        except BaseException:
            if was_owned and not self._owns_device:
                self._closed = True
            raise
        self._owns_device = result.binding.owns_device
        if result.outcome == "failed":
            self._interface_number = None
            if was_owned and not result.binding.owns_device:
                self._closed = True
            return "failed"
        self._apply_usb_binding_locked(result.binding)
        if result.outcome == "reset":
            logger.warning("Reset SM2 USB device during open 0x86 sync recovery")
        return result.outcome

    def _probe_open_ping_locked(self, attempt: int) -> Literal["ok", "retry", "disconnected"]:
        if self._is_closing():
            return "disconnected"
        tick = (int(self._clock() * 1000) + attempt + 1) & 0xFFFFFFFF
        outcome = self._ping_once_locked(struct.pack(">I", tick), timeout_s=_OPEN_PING_TIMEOUT_S)
        if outcome == "ok":
            self._clear_open_state_locked(clear_leftover=False)
        return outcome

    def _prepare_open_retry_locked(self, *, use_reset: bool, settle_delay_s: float) -> bool:
        if self._is_closing():
            return False
        self._clear_open_state_locked()
        if not use_reset:
            return self._clear_halts()
        outcome = self._reset_device_on_open_locked(settle_delay_s=settle_delay_s)
        if outcome == "failed":
            return False
        return self._clear_halts() if outcome == "unsupported" else True

    def _drain_open_in_locked(self) -> bool:
        if self._is_closing():
            return False
        now = self._clock()
        drain = self._drain_stale_in_status(deadline=now + _OPEN_STALE_DRAIN_BUDGET_S, now=now)
        return drain != "disconnected"

    def sync_on_open(
        self,
        *,
        retries: int = 3,
        retry_delay_s: float = 0.3,
        allow_reset: bool = True,
    ) -> bool:
        """Synchronize the bulk pipe on open via ``0x86`` echo, endpoint flush, and USB reset."""
        delay_s = max(0.0, float(retry_delay_s))
        with self._lock:
            return run_open_sync(
                retries=retries,
                retry_delay_s=delay_s,
                allow_reset=allow_reset,
                probe_ping=self._probe_open_ping_locked,
                prepare_retry=lambda use_reset: self._prepare_open_retry_locked(
                    use_reset=use_reset,
                    settle_delay_s=delay_s,
                ),
                drain_in=self._drain_open_in_locked,
                sleep=self._wait_or_sleep,
            )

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
        self._closing.set()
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
