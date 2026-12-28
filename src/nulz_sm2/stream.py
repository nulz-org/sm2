"""Monotonic CAN sub-batch timestamping and dedicated full-duplex ``0x1C`` streaming worker."""

from __future__ import annotations

import contextlib
import ctypes
import dataclasses
import logging
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Self

from nulz_sm2.errors import (
    Sm2DisconnectedError,
    Sm2Error,
    Sm2InvalidParameterError,
    Sm2TimeoutError,
    Sm2UsbIoError,
)
from nulz_sm2.protocol import (
    CAN_MAX_SHUTTLE_TX_BLOCKS,
    FifoClearMask,
    FifoStatus,
    Sm2CanFrame,
    can_frame_block_count,
)
from nulz_sm2.transport import DEFAULT_PIPE_RECOVERY_BUDGET_S

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence

    from nulz_sm2.device import Sm2Device

logger = logging.getLogger("nulz_sm2.stream")

DEFAULT_MAX_BATCH_SPREAD_S = 0.5
DEFAULT_FIRST_BATCH_SPREAD_CAP_S = 0.05
DEFAULT_STREAM_RX_QUEUE_SIZE = 16_384
DEFAULT_STREAM_MAX_RX_FRAMES = 255
DEFAULT_STREAM_IDLE_POLL_S = 0.001
DEFAULT_STREAM_MAX_CONSECUTIVE_TRANSIENT = 10
_NOMINAL_CAN_FRAME_BITS = 120.0
_QOS_CLASS_USER_INTERACTIVE = 0x21
_WIN_THREAD_PRIORITY_ABOVE_NORMAL = 1
_BUILTIN_MONOTONIC = time.monotonic
_COARSE_MONOTONIC_THRESHOLD_S = 1e-4


def high_res_monotonic_clock() -> Callable[[], float]:
    """Return a sub-ms monotonic clock aligned to ``time.monotonic()``.

    Python 3.11/3.12 on Windows implements ``time.monotonic()`` via
    ``GetTickCount64()`` (1..15.6 ms ticks), which can collapse back-to-back
    ``0x1C`` shuttles onto identical timestamps. When ``time.monotonic()`` has
    coarse resolution (> 0.1 ms), anchor ``time.perf_counter()`` to
    ``time.monotonic()`` once so timestamps stay high-resolution and aligned
    with callers comparing against ``time.monotonic()``.
    """
    try:
        mono_res = float(time.get_clock_info("monotonic").resolution)
        perf_res = float(time.get_clock_info("perf_counter").resolution)
    except (OSError, ValueError):
        return time.monotonic
    if mono_res > _COARSE_MONOTONIC_THRESHOLD_S and perf_res < mono_res:
        origin = time.monotonic() - time.perf_counter()
        perf_counter = time.perf_counter
        return lambda: origin + perf_counter()
    return time.monotonic


def _elevate_current_thread_priority() -> None:
    """Best-effort OS scheduling boost for the dedicated USB shuttle thread."""
    if sys.platform == "darwin":
        with contextlib.suppress(OSError, AttributeError):
            libc = ctypes.CDLL(None)
            set_qos = libc.pthread_set_qos_class_self_np
            set_qos.argtypes = [ctypes.c_uint, ctypes.c_int]
            set_qos.restype = ctypes.c_int
            set_qos(_QOS_CLASS_USER_INTERACTIVE, 0)
    elif sys.platform == "win32":
        with contextlib.suppress(OSError, AttributeError):
            win_dll = getattr(ctypes, "WinDLL", None)
            if win_dll is not None:
                k32 = win_dll("kernel32")
                k32.SetThreadPriority(k32.GetCurrentThread(), _WIN_THREAD_PRIORITY_ABOVE_NORMAL)


class CanBatchTimestampPacer:
    """Monotonic sub-batch host timestamping for SM2 ``0x1C`` CAN batches.

    The SM2 / SM2 Pro wire protocol carries no hardware CAN timestamps in
    ``0x1C`` or ``0xFE`` records. This pacer anchors Unix wall-clock timestamps
    to the monotonic clock once (preventing NTP step jumps) and distributes
    multi-frame batches evenly across their exact ``(prev_poll, now]`` USB poll
    window, preserving FIFO order, strict monotonicity, and genuine bus pauses
    observed across empty polls.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        max_spread_s: float = DEFAULT_MAX_BATCH_SPREAD_S,
        first_batch_spread_cap_s: float = DEFAULT_FIRST_BATCH_SPREAD_CAP_S,
    ) -> None:
        self._clock = high_res_monotonic_clock() if clock is _BUILTIN_MONOTONIC else clock
        self._wall_clock = wall_clock
        self._anchor_wall_to_monotonic = wall_clock is time.time
        self._wall_origin: float | None = None
        self._max_spread_s = max(0.001, float(max_spread_s))
        self._first_batch_spread_cap_s = max(0.001, float(first_batch_spread_cap_s))
        self._prev_poll_mono: list[float | None] = [None, None, None]
        self._last_frame_mono: list[float | None] = [None, None, None]
        self._last_frame_wall: list[float | None] = [None, None, None]

    def reset_bus(self, bus_idx: int, *, preserve_monotonic_floor: bool = False) -> None:
        """Reset poll-window state for ``bus_idx`` after reconfigure or FIFO flush."""
        if not (0 <= bus_idx < 3):
            return
        self._prev_poll_mono[bus_idx] = None
        if not preserve_monotonic_floor:
            self._last_frame_mono[bus_idx] = None
            self._last_frame_wall[bus_idx] = None

    def observe_frames(self, bus_idx: int, frames: Sequence[Sm2CanFrame]) -> None:
        """Advance monotonic floors past externally stamped (e.g. ``0xFE``) frames."""
        if not (0 <= bus_idx < 3):
            return
        for frame in frames:
            if frame.monotonic_s is not None:
                prev_m = self._last_frame_mono[bus_idx]
                if prev_m is None or frame.monotonic_s > prev_m:
                    self._last_frame_mono[bus_idx] = frame.monotonic_s
            if frame.timestamp_s > 0.0:
                prev_w = self._last_frame_wall[bus_idx]
                if prev_w is None or frame.timestamp_s > prev_w:
                    self._last_frame_wall[bus_idx] = frame.timestamp_s

    def _wall_for_mono(
        self,
        mono_s: float,
        *,
        batch_now_mono: float,
        batch_now_wall: float,
    ) -> float:
        if self._anchor_wall_to_monotonic:
            if self._wall_origin is None:
                self._wall_origin = batch_now_wall - batch_now_mono
            return self._wall_origin + mono_s
        return batch_now_wall - (batch_now_mono - mono_s)

    @staticmethod
    def _pace_interval(floor: float, end: float, count: int) -> list[float]:
        dt = end - floor
        if dt <= 0.0:
            return [end] * count
        step = dt / count
        return [end if idx == count - 1 else floor + step * (idx + 1) for idx in range(count)]

    def _compute_sub_batch_monos(
        self,
        bus_idx: int,
        count: int,
        *,
        t_mono: float,
        bitrate: int,
    ) -> list[float]:
        if count <= 1:
            return [t_mono] * count

        prev_poll = self._prev_poll_mono[bus_idx]
        last_mono = self._last_frame_mono[bus_idx]
        if prev_poll is not None and 0.0 < (t_mono - prev_poll) <= self._max_spread_s:
            floor = prev_poll if last_mono is None else max(prev_poll, last_mono)
            return self._pace_interval(floor, t_mono, count)

        # First batch after open/flush or after an idle ad-hoc gap: bound spread using
        # nominal CAN wire frame duration so we never invent artificial long pauses.
        nominal_step = _NOMINAL_CAN_FRAME_BITS / max(10_000, int(bitrate))
        max_span = self._first_batch_spread_cap_s
        if prev_poll is not None:
            max_span = min(max_span, max(0.0, t_mono - prev_poll))
        if last_mono is not None:
            max_span = min(max_span, max(0.0, t_mono - last_mono))
        span = min(nominal_step * (count - 1), max_span)
        if span <= 0.0:
            return [t_mono] * count
        if last_mono is not None and (t_mono - span) <= last_mono:
            return self._pace_interval(last_mono, t_mono, count)
        start = t_mono - span
        step = span / (count - 1)
        return [t_mono if idx == count - 1 else start + step * idx for idx in range(count)]

    def stamp_batch(
        self,
        bus_idx: int,
        frames: Sequence[Sm2CanFrame],
        *,
        bitrate: int = 500_000,
        now_mono: float | None = None,
        now_wall: float | None = None,
    ) -> list[Sm2CanFrame]:
        """Assign monotonic ``(timestamp_s, monotonic_s)`` across a batch from ``0x1C``."""
        t_mono = self._clock() if now_mono is None else float(now_mono)
        t_wall = self._wall_clock() if now_wall is None else float(now_wall)
        last_mono = self._last_frame_mono[bus_idx]
        if last_mono is not None and t_mono < last_mono:
            t_mono = last_mono

        bus_positions: list[int] = [
            idx for idx, frame in enumerate(frames) if not frame.is_status_event
        ]
        n_bus = len(bus_positions)
        if n_bus == 0:
            self._prev_poll_mono[bus_idx] = t_mono
            if not frames:
                return []
            status_wall = self._wall_for_mono(t_mono, batch_now_mono=t_mono, batch_now_wall=t_wall)
            return [
                dataclasses.replace(frame, timestamp_s=status_wall, monotonic_s=t_mono)
                for frame in frames
            ]

        bus_monos = self._compute_sub_batch_monos(bus_idx, n_bus, t_mono=t_mono, bitrate=bitrate)
        mono_by_index = dict(zip(bus_positions, bus_monos, strict=True))
        wall_floor = self._last_frame_wall[bus_idx]
        stamped: list[Sm2CanFrame] = []
        for idx, frame in enumerate(frames):
            f_mono = mono_by_index.get(idx, t_mono)
            f_wall = self._wall_for_mono(f_mono, batch_now_mono=t_mono, batch_now_wall=t_wall)
            if not frame.is_status_event:
                if wall_floor is not None and f_wall < wall_floor:
                    f_wall = wall_floor
                wall_floor = f_wall
            stamped.append(dataclasses.replace(frame, timestamp_s=f_wall, monotonic_s=f_mono))

        self._prev_poll_mono[bus_idx] = t_mono
        self._last_frame_mono[bus_idx] = t_mono
        if wall_floor is not None:
            self._last_frame_wall[bus_idx] = wall_floor
        return stamped


@dataclass(frozen=True)
class Sm2CanStreamStats:
    """Live telemetry counters for one active ``Sm2CanStream`` worker."""

    shuttle_count: int = 0
    rx_frame_count: int = 0
    tx_frame_count: int = 0
    rx_queue_drops: int = 0
    max_poll_gap_s: float = 0.0
    recovered_io_errors: int = 0
    transient_timeouts: int = 0
    last_fifo_status: FifoStatus = field(default_factory=FifoStatus)


@dataclass
class _TxSubmission:
    frames: tuple[Sm2CanFrame, ...]
    blocks: int
    deadline: float
    done: threading.Event = field(default_factory=threading.Event)
    error: BaseException | None = None


class Sm2CanStream:
    """Dedicated background full-duplex ``0x1C`` CAN shuttle stream.

    Decouples USB ``0x1C`` polling from application/UI/recording work, coalesces
    queued TX frames directly onto the next ``0x1C`` shuttle alongside RX draining,
    and buffers incoming frames in a bounded host ring with monotonic timestamps.
    """

    def __init__(  # noqa: PLR0913
        self,
        device: Sm2Device,
        bus_idx: int,
        *,
        max_rx_frames: int = DEFAULT_STREAM_MAX_RX_FRAMES,
        rx_queue_size: int = DEFAULT_STREAM_RX_QUEUE_SIZE,
        idle_poll_interval_s: float = DEFAULT_STREAM_IDLE_POLL_S,
        shuttle_timeout_s: float = 1.0,
        max_consecutive_transient: int = DEFAULT_STREAM_MAX_CONSECUTIVE_TRANSIENT,
        include_status_events: bool = False,
        clock: Callable[[], float] | None = None,
        auto_start: bool = True,
    ) -> None:
        if bus_idx not in (0, 1, 2):
            raise Sm2InvalidParameterError(f"invalid CAN bus index {bus_idx}; expected 0, 1, or 2")
        if rx_queue_size <= 0:
            raise Sm2InvalidParameterError(f"rx_queue_size must be positive, got {rx_queue_size}")

        self.device = device
        self.bus_idx = int(bus_idx)
        self._max_rx_frames = max(1, min(0xFFFF, int(max_rx_frames)))
        self._rx_queue_size = int(rx_queue_size)
        self._idle_poll_interval_s = max(0.0, float(idle_poll_interval_s))
        self._shuttle_timeout_s = max(0.1, float(shuttle_timeout_s))
        self._recovery_budget_s = max(
            0.0,
            float(
                getattr(
                    device.transport,
                    "pipe_recovery_budget_s",
                    DEFAULT_PIPE_RECOVERY_BUDGET_S,
                )
            ),
        )
        self._max_consecutive_transient = max(1, int(max_consecutive_transient))
        self._include_status_events = bool(include_status_events)
        self._clock: Callable[[], float] = (
            high_res_monotonic_clock() if (clock is None or clock is _BUILTIN_MONOTONIC) else clock
        )

        self._stop = threading.Event()
        self._closed = False
        self._terminal_error: BaseException | None = None

        self._rx_lock = threading.Lock()
        self._rx_cond = threading.Condition(self._rx_lock)
        self._rx_queue: deque[Sm2CanFrame] = deque()
        self._flush_epoch = 0

        self._tx_lock = threading.Lock()
        self._tx_cond = threading.Condition(self._tx_lock)
        self._tx_pending: deque[_TxSubmission] = deque()
        self._tx_free_known = bool(
            getattr(
                device,
                "_has_fifo_status",
                device.last_fifo_status.can_tx_free(self.bus_idx) > 0,
            )
        )

        self._stats_lock = threading.Lock()
        self._shuttle_count = 0
        self._rx_frame_count = 0
        self._tx_frame_count = 0
        self._rx_queue_drops = 0
        self._max_poll_gap_s = 0.0
        self._transient_timeouts = 0
        self._baseline_io_recoveries = int(getattr(device.transport, "recovered_io_errors", 0))
        self._last_fifo_status = device.last_fifo_status

        self._thread: threading.Thread | None = None
        if auto_start:
            self.start()

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._closed

    def stats(self) -> Sm2CanStreamStats:
        """Return a consistent snapshot of streaming counters."""
        current_recoveries = int(getattr(self.device.transport, "recovered_io_errors", 0))
        recovered_delta = max(0, current_recoveries - self._baseline_io_recoveries)
        with self._stats_lock:
            return Sm2CanStreamStats(
                shuttle_count=self._shuttle_count,
                rx_frame_count=self._rx_frame_count,
                tx_frame_count=self._tx_frame_count,
                rx_queue_drops=self._rx_queue_drops,
                max_poll_gap_s=self._max_poll_gap_s,
                recovered_io_errors=recovered_delta,
                transient_timeouts=self._transient_timeouts,
                last_fifo_status=self._last_fifo_status,
            )

    def start(self) -> None:
        """Start the dedicated background ``0x1C`` shuttle thread."""
        if self._closed:
            raise Sm2DisconnectedError("SM2 CAN stream is closed")
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run,
            name=f"sm2-can{self.bus_idx}-shuttle",
            daemon=True,
        )
        self._thread.start()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()

    def close(self) -> None:
        """Stop the shuttle thread cleanly and wake all waiting RX/TX callers."""
        self._stop.set()
        with self._tx_cond:
            self._closed = True
            while self._tx_pending:
                sub = self._tx_pending.popleft()
                sub.error = Sm2DisconnectedError("SM2 CAN stream closed")
                sub.done.set()
            self._tx_cond.notify_all()
        with self._rx_cond:
            self._rx_cond.notify_all()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            join_timeout = max(2.0, 2.0 * self._shuttle_timeout_s + self._recovery_budget_s + 0.2)
            thread.join(timeout=join_timeout)

    @contextlib.contextmanager
    def _device_lock(self) -> Generator[None]:
        lock = getattr(self.device, "_lock", None)
        if lock is not None:
            with lock:
                yield
        else:
            yield

    def flush(self) -> None:
        """Clear both adapter hardware CAN RX FIFO and host stream RX queue."""
        clear_bit = (
            FifoClearMask.CAN0_RX,
            FifoClearMask.CAN1_RX,
            FifoClearMask.CAN2_RX,
        )[self.bus_idx]
        with self._device_lock():
            self.device.clear_fifos(clear_bit)
            with self._rx_cond:
                self._flush_epoch += 1
                self._rx_queue.clear()

    def _normalize_tx_frames(
        self, frames: Sm2CanFrame | Sequence[Sm2CanFrame]
    ) -> tuple[Sm2CanFrame, ...]:
        items = (frames,) if isinstance(frames, Sm2CanFrame) else tuple(frames)
        out: list[Sm2CanFrame] = []
        for frame in items:
            normalized = (
                frame
                if frame.bus_idx == self.bus_idx
                else dataclasses.replace(frame, bus_idx=self.bus_idx)
            )
            normalized.validate()
            out.append(normalized)
        return tuple(out)

    def send(
        self,
        frames: Sm2CanFrame | Sequence[Sm2CanFrame],
        *,
        timeout_s: float = 1.0,
    ) -> None:
        """Queue CAN frame(s) onto the next ``0x1C`` shuttle and wait for USB handoff."""
        normalized = self._normalize_tx_frames(frames)
        if not normalized:
            return
        blocks = sum(can_frame_block_count(len(frame.data)) for frame in normalized)
        if blocks > CAN_MAX_SHUTTLE_TX_BLOCKS:
            raise Sm2InvalidParameterError(
                f"CAN TX batch requires {blocks} blocks, exceeding max {CAN_MAX_SHUTTLE_TX_BLOCKS}"
            )
        wait_s = max(0.05, float(timeout_s))
        sub = _TxSubmission(
            frames=normalized,
            blocks=blocks,
            deadline=self._clock() + wait_s,
        )
        with self._tx_cond:
            if self._closed:
                raise Sm2DisconnectedError("SM2 CAN stream is closed")
            if self._terminal_error is not None:
                raise self._terminal_error
            self._tx_pending.append(sub)
            self._tx_cond.notify()

        wait_budget_s = (
            max(wait_s + self._shuttle_timeout_s, 2.0 * self._shuttle_timeout_s)
            + self._recovery_budget_s
            + 0.2
        )
        finished = sub.done.wait(timeout=wait_budget_s)
        if not finished:
            with self._tx_cond:
                if sub.done.is_set():
                    if sub.error is not None:
                        raise sub.error
                    return
                with contextlib.suppress(ValueError):
                    self._tx_pending.remove(sub)
                if self._terminal_error is not None:
                    raise self._terminal_error
            raise Sm2TimeoutError(f"SM2 CAN{self.bus_idx} stream TX timed out after {wait_s:.2f}s")
        if sub.error is not None:
            raise sub.error

    def recv_batch(
        self,
        *,
        max_frames: int = 256,
        timeout_s: float = 0.1,
    ) -> list[Sm2CanFrame]:
        """Pop up to ``max_frames`` buffered frames, blocking up to ``timeout_s`` if empty."""
        limit = max(1, int(max_frames))
        wait_s = max(0.0, float(timeout_s))
        deadline = self._clock() + wait_s if wait_s > 0.0 else 0.0

        with self._rx_cond:
            while not self._rx_queue:
                if self._terminal_error is not None:
                    raise self._terminal_error
                if self._closed or wait_s <= 0.0:
                    return []
                rem = deadline - self._clock()
                if rem <= 0.0:
                    return []
                self._rx_cond.wait(timeout=rem)

            take = min(limit, len(self._rx_queue))
            pop = self._rx_queue.popleft
            return [pop() for _ in range(take)]

    def recv(self, *, timeout_s: float = 0.1) -> Sm2CanFrame | None:
        """Pop one buffered CAN frame, or ``None`` on timeout."""
        batch = self.recv_batch(max_frames=1, timeout_s=timeout_s)
        return batch[0] if batch else None

    def _pop_tx_batch(self) -> tuple[list[_TxSubmission], list[Sm2CanFrame]]:
        now = self._clock()
        tx_free = self.device.last_fifo_status.can_tx_free(self.bus_idx)
        budget = (
            min(CAN_MAX_SHUTTLE_TX_BLOCKS, tx_free)
            if self._tx_free_known
            else CAN_MAX_SHUTTLE_TX_BLOCKS
        )
        taken_subs: list[_TxSubmission] = []
        taken_frames: list[Sm2CanFrame] = []
        used_blocks = 0

        with self._tx_cond:
            while self._tx_pending:
                head = self._tx_pending[0]
                if now >= head.deadline:
                    self._tx_pending.popleft()
                    head.error = Sm2TimeoutError(
                        f"SM2 CAN{self.bus_idx} TX FIFO full; send deadline expired"
                    )
                    head.done.set()
                    continue
                if used_blocks + head.blocks > budget:
                    break
                self._tx_pending.popleft()
                taken_subs.append(head)
                taken_frames.extend(head.frames)
                used_blocks += head.blocks
        return taken_subs, taken_frames

    def _enqueue_rx_frames(
        self,
        frames: Sequence[Sm2CanFrame],
        *,
        epoch: int | None = None,
    ) -> int:
        if not frames:
            return 0
        accepted = (
            list(frames)
            if self._include_status_events
            else [frame for frame in frames if not frame.is_status_event]
        )
        if not accepted:
            return 0
        dropped = 0
        with self._rx_cond:
            if epoch is not None and epoch != self._flush_epoch:
                return 0
            overflow = (len(self._rx_queue) + len(accepted)) - self._rx_queue_size
            if overflow > 0:
                pop = self._rx_queue.popleft
                for _ in range(min(overflow, len(self._rx_queue))):
                    pop()
                dropped = overflow
                if len(accepted) > self._rx_queue_size:
                    accepted = accepted[-self._rx_queue_size :]
            self._rx_queue.extend(accepted)
            self._rx_cond.notify_all()
        if dropped:
            with self._stats_lock:
                self._rx_queue_drops += dropped
        return len(accepted)

    def _fail_terminal(self, error: BaseException, inflight_subs: Sequence[_TxSubmission]) -> None:
        for sub in inflight_subs:
            sub.error = error
            sub.done.set()
        with self._tx_cond:
            self._terminal_error = error
            while self._tx_pending:
                sub = self._tx_pending.popleft()
                sub.error = error
                sub.done.set()
            self._tx_cond.notify_all()
        with self._rx_cond:
            self._terminal_error = error
            self._rx_cond.notify_all()

    def _wait_idle(self) -> None:
        if self._idle_poll_interval_s <= 0.0 or self._stop.is_set():
            return
        with self._tx_cond:
            if not self._tx_pending and not self._stop.is_set() and not self._closed:
                self._tx_cond.wait(timeout=self._idle_poll_interval_s)

    def _record_shuttle_success(
        self,
        *,
        status: FifoStatus,
        rx_count: int,
        tx_count: int,
        last_shuttle_mono: float | None,
    ) -> float:
        now = self._clock()
        gap = (now - last_shuttle_mono) if last_shuttle_mono is not None else 0.0
        self._tx_free_known = True
        with self._stats_lock:
            self._shuttle_count += 1
            self._rx_frame_count += rx_count
            self._tx_frame_count += tx_count
            self._last_fifo_status = status
            self._max_poll_gap_s = max(self._max_poll_gap_s, gap)
        return now

    def _handle_shuttle_error(
        self,
        exc: Sm2Error,
        inflight_subs: Sequence[_TxSubmission],
        consecutive_transient: int,
    ) -> tuple[bool, int]:
        """Classify a shuttle error. Returns ``(should_continue, updated_consecutive)``."""
        for sub in inflight_subs:
            sub.error = exc
            sub.done.set()

        if isinstance(exc, Sm2TimeoutError):
            updated = consecutive_transient + 1
            with self._stats_lock:
                self._transient_timeouts += 1
            if updated < self._max_consecutive_transient:
                return True, updated
            escalated = Sm2DisconnectedError(
                f"SM2 CAN{self.bus_idx} stream timed out repeatedly ({exc}); verify the USB cable "
                "and 12V OBD power on pin 16, then reconnect the adapter."
            )
            self._fail_terminal(escalated, ())
            return False, updated

        if isinstance(exc, Sm2UsbIoError) and exc.recovered:
            updated = consecutive_transient + 1
            if updated < self._max_consecutive_transient:
                return True, updated
            escalated = Sm2DisconnectedError(
                f"SM2 USB bulk I/O failed repeatedly ({exc}); verify the USB cable and "
                "12V OBD power on pin 16, then reconnect the adapter."
            )
            self._fail_terminal(escalated, ())
            return False, updated

        self._fail_terminal(exc, ())
        return False, consecutive_transient

    def _pace_after_shuttle(
        self,
        *,
        status: FifoStatus,
        tx_frames: Sequence[Sm2CanFrame],
        rx_frames: Sequence[Sm2CanFrame],
    ) -> None:
        has_more_tx = bool(self._tx_pending)
        has_more_rx = bool(rx_frames) or status.can_rx_queued(self.bus_idx) > 0
        if has_more_tx and not tx_frames and not has_more_rx:
            if self._idle_poll_interval_s > 0.0:
                self._stop.wait(self._idle_poll_interval_s)
        elif not has_more_tx and not has_more_rx:
            self._wait_idle()

    def _run(self) -> None:
        _elevate_current_thread_priority()
        consecutive_transient = 0
        last_shuttle_mono: float | None = None
        while not self._stop.is_set():
            tx_subs, tx_frames = self._pop_tx_batch()
            try:
                with self._device_lock():
                    with self._rx_cond:
                        epoch = self._flush_epoch
                    status, rx_frames = self.device.can_shuttle(
                        self.bus_idx,
                        tx_frames,
                        max_rx_frames=self._max_rx_frames,
                        timeout_s=self._shuttle_timeout_s,
                    )
            except Sm2Error as exc:
                if self._stop.is_set():
                    for sub in tx_subs:
                        sub.error = Sm2DisconnectedError("SM2 CAN stream closed")
                        sub.done.set()
                    return
                keep_going, consecutive_transient = self._handle_shuttle_error(
                    exc, tx_subs, consecutive_transient
                )
                if not keep_going:
                    return
                continue
            except Exception as exc:  # noqa: BLE001
                self._fail_terminal(exc, tx_subs)
                return

            consecutive_transient = 0
            for sub in tx_subs:
                sub.done.set()

            enqueued = self._enqueue_rx_frames(rx_frames, epoch=epoch)
            last_shuttle_mono = self._record_shuttle_success(
                status=status,
                rx_count=enqueued,
                tx_count=len(tx_frames),
                last_shuttle_mono=last_shuttle_mono,
            )
            self._pace_after_shuttle(status=status, tx_frames=tx_frames, rx_frames=rx_frames)


__all__ = [
    "DEFAULT_FIRST_BATCH_SPREAD_CAP_S",
    "DEFAULT_MAX_BATCH_SPREAD_S",
    "DEFAULT_STREAM_IDLE_POLL_S",
    "DEFAULT_STREAM_MAX_CONSECUTIVE_TRANSIENT",
    "DEFAULT_STREAM_MAX_RX_FRAMES",
    "DEFAULT_STREAM_RX_QUEUE_SIZE",
    "CanBatchTimestampPacer",
    "Sm2CanStream",
    "Sm2CanStreamStats",
    "high_res_monotonic_clock",
]
