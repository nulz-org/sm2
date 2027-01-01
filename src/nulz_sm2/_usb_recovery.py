"""Bounded USB pipe recovery, endpoint flush, and device reset helpers for SM2."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Literal, Protocol, cast

import usb.core
import usb.util

from nulz_sm2._usb_io import (
    PyUsbDevice,
    UsbDeviceLike,
    is_usb_disconnect_exc,
    is_usb_not_supported_exc,
    is_usb_reenum_exc,
    read_usb_serial,
    release_usb_device,
)
from nulz_sm2.errors import Sm2DisconnectedError, Sm2Error, Sm2TimeoutError, Sm2UsbIoError
from nulz_sm2.protocol import HEADER_SIZE, MAX_PAYLOAD_SIZE

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

_STALE_DRAIN_MAX_CHUNKS = 16
_STALE_DRAIN_TIMEOUT_MS = 10
_STALE_DRAIN_DEADLINE_STRIDE = 8
RESET_REENUM_POLL_S = 0.15
RESET_REENUM_BUDGET_S = 1.0
RESET_REENUM_MAX_POLLS = 5


def clear_usb_endpoint_halts(dev: object, ep_out: int, ep_in: int) -> bool:
    """Clear Bulk OUT/IN endpoint halts; return ``False`` on device disconnect."""
    clear_halt = getattr(dev, "clear_halt", None)
    if not callable(clear_halt):
        return True
    for ep in (ep_out, ep_in):
        try:
            clear_halt(ep)
        except (usb.core.USBError, OSError, NotImplementedError) as exc:
            if is_usb_disconnect_exc(exc):
                return False
    return True


def _drain_timeout_ms(
    clock: Callable[[], float],
    deadline: float | None,
    now: float | None = None,
) -> int | None:
    if deadline is None:
        return _STALE_DRAIN_TIMEOUT_MS
    rem_s = deadline - (clock() if now is None else now)
    if rem_s <= 0.0:
        return None
    return min(_STALE_DRAIN_TIMEOUT_MS, max(1, int(rem_s * 1000)))


def drain_stale_bulk_in(
    read_chunk: Callable[[int, int], bytes],
    *,
    drain_size: int,
    clock: Callable[[], float],
    deadline: float | None = None,
    now: float | None = None,
) -> Literal["ok", "budget_exceeded", "disconnected"]:
    """Flush residual Bulk IN bytes within a bounded chunk count and time budget."""
    max_chunks = max(
        _STALE_DRAIN_MAX_CHUNKS,
        (HEADER_SIZE + MAX_PAYLOAD_SIZE + drain_size - 1) // drain_size + 1,
    )
    timeout_ms = _drain_timeout_ms(clock, deadline, now)
    if timeout_ms is None:
        return "budget_exceeded"
    for idx in range(max_chunks):
        if idx > 0 and idx % _STALE_DRAIN_DEADLINE_STRIDE == 0:
            timeout_ms = _drain_timeout_ms(clock, deadline)
            if timeout_ms is None:
                return "budget_exceeded"
        try:
            chunk = read_chunk(drain_size, timeout_ms)
        except Sm2DisconnectedError:
            return "disconnected"
        except Sm2Error:
            break
        if not chunk:
            break
    return "ok"


_USB_RECOVERY_FAILED_MSG = (
    "USB pipe recovery failed; verify the USB cable and "
    "12V OBD power on pin 16, then reconnect the adapter."
)


@dataclass(frozen=True)
class UsbDeviceIdentity:
    """Physical USB identity snapshot captured before a device reset."""

    bus: int | None
    address: int | None
    port_numbers: tuple[int, ...] | None
    usb_serial: str | None
    usb_serial_unique: bool = False


@dataclass(frozen=True)
class UsbRediscovery:
    """Pre-reset identity capture and post-reset device matching hooks."""

    prepare_identity: Callable[[PyUsbDevice], UsbDeviceIdentity]
    rediscover: Callable[[UsbDeviceIdentity], PyUsbDevice | None]


@dataclass(frozen=True)
class UsbDeviceBinding:
    """Active USB device handle and claimed bulk endpoint parameters."""

    dev: UsbDeviceLike
    ep_out: int
    ep_in: int
    chunk_size: int
    interface_number: int | None
    owns_device: bool


@dataclass(frozen=True)
class UsbResetResult:
    """Outcome of a bounded USB device reset and re-claim attempt."""

    outcome: Literal["reset", "unsupported", "failed"]
    binding: UsbDeviceBinding


def _device_port_numbers(dev: object) -> tuple[int, ...] | None:
    raw = getattr(dev, "port_numbers", None)
    if not raw:
        return None
    return tuple(int(p) for p in raw)


def capture_usb_device_identity(dev: PyUsbDevice) -> UsbDeviceIdentity:
    """Capture stable physical USB identifiers for ``dev`` prior to reset."""
    raw_bus = getattr(dev, "bus", None)
    raw_addr = getattr(dev, "address", None)
    return UsbDeviceIdentity(
        bus=int(raw_bus) if isinstance(raw_bus, int) and not isinstance(raw_bus, bool) else None,
        address=(
            int(raw_addr) if isinstance(raw_addr, int) and not isinstance(raw_addr, bool) else None
        ),
        port_numbers=_device_port_numbers(dev),
        usb_serial=read_usb_serial(dev),
    )


def _verify_usb_serial_unique(
    dev: PyUsbDevice,
    usb_serial: str,
    initial_devices: Sequence[PyUsbDevice],
) -> bool:
    if len(initial_devices) <= 1:
        return True
    unique = True
    for other in initial_devices:
        if other is dev or not getattr(other, "iSerialNumber", 0):
            continue
        other_serial = read_usb_serial(other)
        release_usb_device(other, None)
        if other_serial is None or other_serial == usb_serial:
            unique = False
            break
    return unique


def _match_by_usb_serial(
    candidates: Sequence[PyUsbDevice],
    usb_serial: str,
) -> PyUsbDevice | None:
    probed: list[PyUsbDevice] = []
    matches: list[PyUsbDevice] = []
    for candidate in candidates:
        if not getattr(candidate, "iSerialNumber", 0):
            continue
        probed.append(candidate)
        if read_usb_serial(candidate) == usb_serial:
            matches.append(candidate)
    selected = matches[0] if len(matches) == 1 else None
    for candidate in probed:
        if candidate is not selected:
            release_usb_device(candidate, None)
    return selected


def _verify_candidate_serial(candidate: PyUsbDevice, expected_serial: str | None) -> bool:
    if expected_serial is None:
        return True
    if not getattr(candidate, "iSerialNumber", 0):
        return False
    if read_usb_serial(candidate) == expected_serial:
        return True
    release_usb_device(candidate, None)
    return False


def match_reenumerated_usb_device(
    candidates: Sequence[PyUsbDevice],
    identity: UsbDeviceIdentity,
    *,
    allow_address_change_without_port: bool = False,
) -> PyUsbDevice | None:
    """Find the same physical USB adapter after a reset/re-enumeration, failing closed."""
    if identity.bus is not None and identity.port_numbers is not None:
        port_matches = [
            d
            for d in candidates
            if getattr(d, "bus", None) == identity.bus
            and _device_port_numbers(d) == identity.port_numbers
        ]
        if len(port_matches) != 1:
            return None
        matched = port_matches[0]
        return matched if _verify_candidate_serial(matched, identity.usb_serial) else None

    if identity.usb_serial is not None and (
        allow_address_change_without_port or identity.usb_serial_unique
    ):
        return _match_by_usb_serial(candidates, identity.usb_serial)

    if identity.bus is not None and identity.address is not None:
        exact = [
            d
            for d in candidates
            if getattr(d, "bus", None) == identity.bus
            and getattr(d, "address", None) == identity.address
        ]
        if len(exact) == 1:
            matched = exact[0]
            if _verify_candidate_serial(matched, identity.usb_serial):
                return matched

    if identity.usb_serial is None and allow_address_change_without_port and len(candidates) == 1:
        cand_bus = getattr(candidates[0], "bus", None)
        if identity.bus is None or cand_bus == identity.bus:
            return candidates[0]
    return None


def make_usb_rediscovery(
    find_devices: Callable[[], Sequence[PyUsbDevice]],
    *,
    initial_devices: Sequence[PyUsbDevice],
) -> UsbRediscovery:
    """Build lazy pre-reset identity and bounded post-reset rediscovery hooks."""
    initial_snapshot = tuple(initial_devices)
    allow_addr_change = len(initial_snapshot) == 1

    def _prepare_identity(dev: PyUsbDevice) -> UsbDeviceIdentity:
        identity = capture_usb_device_identity(dev)
        if identity.port_numbers is None and identity.usb_serial is not None:
            return replace(
                identity,
                usb_serial_unique=_verify_usb_serial_unique(
                    dev, identity.usb_serial, initial_snapshot
                ),
            )
        return identity

    def _rediscover(identity: UsbDeviceIdentity) -> PyUsbDevice | None:
        return match_reenumerated_usb_device(
            find_devices(),
            identity,
            allow_address_change_without_port=allow_addr_change,
        )

    return UsbRediscovery(prepare_identity=_prepare_identity, rediscover=_rediscover)


def _reset_unowned_device(
    binding: UsbDeviceBinding,
    reset_fn: Callable[[], object],
) -> UsbResetResult:
    try:
        reset_fn()
    except (usb.core.USBError, OSError, NotImplementedError) as exc:
        outcome: Literal["unsupported", "failed"] = (
            "unsupported" if is_usb_not_supported_exc(exc) else "failed"
        )
        return UsbResetResult(outcome=outcome, binding=binding)
    return UsbResetResult(outcome="reset", binding=binding)


def _try_claim_binding(
    dev: PyUsbDevice,
    *,
    claim_device: Callable[[PyUsbDevice], tuple[int, int, int, int]],
    on_disposed: Callable[[], None] | None = None,
) -> UsbDeviceBinding | None:
    try:
        intf_num, ep_out, ep_in, chunk_size = claim_device(dev)
    except Sm2DisconnectedError:
        release_usb_device(dev, None)
        if on_disposed is not None:
            on_disposed()
        return None
    except BaseException:
        release_usb_device(dev, None)
        if on_disposed is not None:
            on_disposed()
        raise
    return UsbDeviceBinding(
        dev=dev,
        ep_out=ep_out,
        ep_in=ep_in,
        chunk_size=chunk_size,
        interface_number=intf_num,
        owns_device=True,
    )


def _wait_for_reenum_poll(  # noqa: PLR0913
    *,
    poll_idx: int,
    deadline: float,
    poll_delay_s: float,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    is_closed: Callable[[], bool],
) -> bool:
    if is_closed():
        return False
    if poll_idx == 0:
        return True
    rem_s = deadline - clock()
    if rem_s <= 0.0:
        return False
    if poll_delay_s > 0.0:
        sleep(min(poll_delay_s, rem_s))
    return not is_closed()


def _rediscover_after_reset(  # noqa: PLR0913
    binding: UsbDeviceBinding,
    identity: UsbDeviceIdentity,
    *,
    claim_device: Callable[[PyUsbDevice], tuple[int, int, int, int]],
    rediscover_device: Callable[[UsbDeviceIdentity], PyUsbDevice | None] | None,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    is_closed: Callable[[], bool],
    poll_delay_s: float,
    reenum_budget_s: float,
    max_reenum_polls: int,
) -> UsbResetResult:
    failed = UsbResetResult(
        outcome="failed",
        binding=replace(binding, interface_number=None, owns_device=False),
    )
    if rediscover_device is None:
        return failed
    deadline = clock() + max(0.05, float(reenum_budget_s))
    for poll_idx in range(max(1, int(max_reenum_polls))):
        if not _wait_for_reenum_poll(
            poll_idx=poll_idx,
            deadline=deadline,
            poll_delay_s=poll_delay_s,
            clock=clock,
            sleep=sleep,
            is_closed=is_closed,
        ):
            break
        try:
            candidate = rediscover_device(identity)
        except (Sm2Error, usb.core.USBError, OSError):
            candidate = None
        if candidate is None:
            continue
        claimed = _try_claim_binding(candidate, claim_device=claim_device)
        if claimed is not None:
            return UsbResetResult(outcome="reset", binding=claimed)
    return failed


def _reset_owned_device_in_place(
    binding: UsbDeviceBinding,
    py_dev: PyUsbDevice,
    reset_fn: Callable[[], object],
    *,
    claim_device: Callable[[PyUsbDevice], tuple[int, int, int, int]],
    on_device_disposed: Callable[[], None] | None,
) -> UsbResetResult | None:
    """Attempt an in-place reset + re-claim; return ``None`` when re-enumeration is needed."""
    disposed_failed = UsbResetResult(
        outcome="failed",
        binding=replace(binding, interface_number=None, owns_device=False),
    )
    try:
        reset_fn()
    except (usb.core.USBError, OSError, NotImplementedError) as exc:
        if is_usb_not_supported_exc(exc):
            reclaimed = _try_claim_binding(
                py_dev, claim_device=claim_device, on_disposed=on_device_disposed
            )
            if reclaimed is None:
                return disposed_failed
            return UsbResetResult(outcome="unsupported", binding=reclaimed)
        release_usb_device(py_dev, None)
        if on_device_disposed is not None:
            on_device_disposed()
        return None if is_usb_reenum_exc(exc) else disposed_failed
    reclaimed = _try_claim_binding(
        py_dev, claim_device=claim_device, on_disposed=on_device_disposed
    )
    return UsbResetResult(outcome="reset", binding=reclaimed) if reclaimed is not None else None


def reset_usb_device(  # noqa: PLR0913
    binding: UsbDeviceBinding,
    *,
    claim_device: Callable[[PyUsbDevice], tuple[int, int, int, int]],
    rediscovery: UsbRediscovery | None,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    is_closed: Callable[[], bool],
    on_interface_released: Callable[[], None] | None = None,
    on_device_disposed: Callable[[], None] | None = None,
    poll_delay_s: float = RESET_REENUM_POLL_S,
    reenum_budget_s: float = RESET_REENUM_BUDGET_S,
    max_reenum_polls: int = RESET_REENUM_MAX_POLLS,
) -> UsbResetResult:
    """Perform one bounded USB device reset, re-claiming or rediscovering owned devices."""
    reset_fn = getattr(binding.dev, "reset", None)
    if not callable(reset_fn):
        return UsbResetResult(outcome="unsupported", binding=binding)
    if not binding.owns_device:
        return _reset_unowned_device(binding, reset_fn)

    py_dev = cast("PyUsbDevice", binding.dev)
    identity = (
        rediscovery.prepare_identity(py_dev)
        if rediscovery is not None
        else capture_usb_device_identity(py_dev)
    )
    if binding.interface_number is not None:
        with contextlib.suppress(usb.core.USBError, OSError, NotImplementedError):
            usb.util.release_interface(py_dev, binding.interface_number)
        if on_interface_released is not None:
            on_interface_released()

    in_place = _reset_owned_device_in_place(
        binding,
        py_dev,
        reset_fn,
        claim_device=claim_device,
        on_device_disposed=on_device_disposed,
    )
    if in_place is not None:
        return in_place
    return _rediscover_after_reset(
        binding,
        identity,
        claim_device=claim_device,
        rediscover_device=rediscovery.rediscover if rediscovery is not None else None,
        clock=clock,
        sleep=sleep,
        is_closed=is_closed,
        poll_delay_s=poll_delay_s,
        reenum_budget_s=reenum_budget_s,
        max_reenum_polls=max_reenum_polls,
    )


class _RecoverPipeFn(Protocol):
    def __call__(
        self,
        *,
        budget_s: float,
        count_io_recovery: bool,
        reason: str,
    ) -> bool: ...


def execute_with_pipe_recovery(  # noqa: PLR0913
    *,
    can_retry: bool,
    allow_recovery: bool,
    recovery_budget_s: float,
    clock: Callable[[], float],
    exchange: Callable[[], tuple[int, bytes]],
    recover_pipe: _RecoverPipeFn,
) -> tuple[int, bytes]:
    """Run one transaction exchange with bounded transient I/O and timeout pipe recovery."""
    recovery_remaining_s = recovery_budget_s
    retrying = False
    while True:
        try:
            return exchange()
        except Sm2UsbIoError as exc:
            if not allow_recovery:
                raise
            rec_start = clock()
            ok = recover_pipe(
                budget_s=max(0.05, recovery_remaining_s),
                count_io_recovery=True,
                reason="I/O error",
            )
            recovery_remaining_s = max(0.0, recovery_remaining_s - (clock() - rec_start))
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
            if not allow_recovery:
                raise
            if not recover_pipe(
                budget_s=max(0.05, recovery_remaining_s),
                count_io_recovery=False,
                reason="timeout",
            ):
                raise Sm2DisconnectedError(f"{exc}. {_USB_RECOVERY_FAILED_MSG}") from exc
            raise


def run_pipe_recovery_loop(  # noqa: PLR0913
    *,
    retries: int,
    retry_delay_s: float,
    budget_s: float,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    probe: Callable[[int, float, float], bool | None],
) -> int | None:
    """Run bounded recovery probes; return 1-based attempt number on success or ``None``."""
    now = clock()
    deadline = now + max(0.05, float(budget_s))
    attempts = max(1, int(retries))
    for attempt in range(attempts):
        if attempt > 0:
            now = clock()
        if now >= deadline:
            break
        outcome = probe(attempt, deadline, now)
        if outcome is True:
            return attempt + 1
        if outcome is False:
            break
        if attempt + 1 < attempts and retry_delay_s > 0.0:
            rem_sleep = deadline - clock()
            if rem_sleep <= 0.0:
                break
            sleep(min(retry_delay_s, rem_sleep))
    return None


def run_open_sync(  # noqa: PLR0913
    *,
    retries: int,
    retry_delay_s: float,
    allow_reset: bool = True,
    probe_ping: Callable[[int], Literal["ok", "retry", "disconnected"]],
    prepare_retry: Callable[[bool], bool],
    drain_in: Callable[[], bool],
    sleep: Callable[[float], None],
) -> bool:
    """Execute bounded open-time ``0x86`` sync with endpoint flush and one USB reset."""
    attempts = max(1, int(retries))
    delay_s = max(0.0, float(retry_delay_s))
    reset_attempted = False
    for attempt in range(attempts):
        probe = probe_ping(attempt)
        if probe == "ok":
            return True
        if probe == "disconnected" or attempt + 1 >= attempts:
            return False
        use_reset = allow_reset and attempt >= 1 and not reset_attempted
        if use_reset:
            reset_attempted = True
        if not prepare_retry(use_reset):
            return False
        if delay_s > 0.0:
            sleep(delay_s)
        if not drain_in():
            return False
    return False
