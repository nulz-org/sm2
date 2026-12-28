"""Tests for monotonic sub-batch CAN timestamping, USB pipe recovery, and ``Sm2CanStream``."""

from __future__ import annotations

import array
import itertools
import struct
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

import pytest
import usb.core

from nulz_sm2.config import GlobalFlags
from nulz_sm2.device import Sm2Device
from nulz_sm2.errors import (
    Sm2DisconnectedError,
    Sm2InvalidParameterError,
    Sm2TimeoutError,
    Sm2UsbIoError,
    SmStatus,
)
from nulz_sm2.protocol import (
    DEFAULT_USB_CHUNK_SIZE,
    HEADER_SIZE,
    MAX_PAYLOAD_SIZE,
    AsyncEventType,
    CanStatusEventType,
    FifoStatus,
    Opcode,
    Sm2CanFrame,
    decode_can_frame_records,
    decode_packet_header,
    encode_can_frame_record,
    encode_fifo_status,
    encode_packet,
)
from nulz_sm2.stream import CanBatchTimestampPacer, Sm2CanStream, high_res_monotonic_clock
from nulz_sm2.transport import Sm2UsbTransport


class _MockUsbError(OSError):
    """Minimal libusb-like error carrying ``errno`` and ``backend_error_code``."""

    def __init__(self, message: str, *, errno: int, backend_error_code: int) -> None:
        super().__init__(errno, message)
        self.errno = errno
        self.backend_error_code = backend_error_code


class _StreamingMockFirmware:
    """Thread-safe in-memory SM2 Pro USB bulk-pipe emulator with fault injection."""

    def __init__(
        self,
        *,
        hw_rx_fifo_capacity: int = 256,
        single_packet_replies: bool = True,
        usb_roundtrip_delay_s: float = 0.0,
    ) -> None:
        self.lock = threading.Lock()
        self.hw_rx_fifo_capacity = hw_rx_fifo_capacity
        self.single_packet_replies = single_packet_replies
        self.usb_roundtrip_delay_s = usb_roundtrip_delay_s
        self.hw_rx_fifo_overflows = 0
        self.can_rx_queues: tuple[deque[Sm2CanFrame], deque[Sm2CanFrame], deque[Sm2CanFrame]] = (
            deque(),
            deque(),
            deque(),
        )
        self.sent_can_frames: list[tuple[int, Sm2CanFrame]] = []
        self.pending_reads: deque[bytes] = deque()
        self.read_sizes_requested: list[int] = []
        self.write_errors: deque[Exception] = deque()
        self.read_errors: deque[Exception] = deque()
        self.clear_halt_error: Exception | None = None
        self.halt_clears = 0
        self.can0_tx_free_override: int | None = None
        self.can_shuttle_calls = 0
        self.tx_shuttle_batch_sizes: list[int] = []
        self.echo_calls = 0
        self.fail_echo_forever = False

    def push_rx_frame(self, bus_idx: int, frame: Sm2CanFrame) -> None:
        with self.lock:
            q = self.can_rx_queues[bus_idx]
            if len(q) >= self.hw_rx_fifo_capacity:
                self.hw_rx_fifo_overflows += 1
                return
            q.append(frame)

    def clear_halt(self, _ep: int) -> None:
        with self.lock:
            self.halt_clears += 1
            if self.clear_halt_error is not None:
                raise self.clear_halt_error

    def _fifo_status_locked(self) -> FifoStatus:
        return FifoStatus(
            can0_tx_free=(
                self.can0_tx_free_override if self.can0_tx_free_override is not None else 128
            ),
            can0_rx_queued=len(self.can_rx_queues[0]),
            can1_tx_free=128,
            can1_rx_queued=len(self.can_rx_queues[1]),
            can2_tx_free=128,
            can2_rx_queued=len(self.can_rx_queues[2]),
            suart_tx_free=512,
            suart_rx_queued=0,
        )

    def _enqueue_reply_locked(self, status: int, payload: bytes = b"") -> None:
        frame = encode_packet(status, payload)
        if self.single_packet_replies or len(frame) <= DEFAULT_USB_CHUNK_SIZE:
            self.pending_reads.append(frame)
        else:
            self.pending_reads.append(frame[:DEFAULT_USB_CHUNK_SIZE])
            self.pending_reads.append(frame[DEFAULT_USB_CHUNK_SIZE:])

    def _cmd_echo_locked(self, payload: bytes) -> tuple[int, bytes]:
        self.echo_calls += 1
        if self.fail_echo_forever:
            raise _MockUsbError("Input/Output Error", errno=5, backend_error_code=-1)
        return SmStatus.SUCCESS, payload

    def _cmd_clear_fifo_locked(self, payload: bytes) -> tuple[int, bytes]:
        mask = struct.unpack_from("<H", payload, 0)[0]
        if mask & 0x0020:
            self.can_rx_queues[0].clear()
        st = self._fifo_status_locked()
        return SmStatus.SUCCESS, struct.pack("<HH", st.can0_tx_free, st.can0_rx_queued)

    def _cmd_can_shuttle_locked(self, payload: bytes) -> tuple[int, bytes]:
        self.can_shuttle_calls += 1
        bus_idx, max_rx = struct.unpack_from("<BH", payload, 0)
        tx_frames = decode_can_frame_records(payload, offset=3, default_bus_idx=bus_idx)
        if tx_frames:
            self.tx_shuttle_batch_sizes.append(len(tx_frames))
            for frame in tx_frames:
                self.sent_can_frames.append((bus_idx, frame))
        q = self.can_rx_queues[bus_idx]
        rx_batch = bytearray()
        count = 0
        while q and count < max_rx and (20 + len(rx_batch) + 16) <= MAX_PAYLOAD_SIZE:
            rx_batch.extend(encode_can_frame_record(q.popleft()))
            count += 1
        st_bytes = encode_fifo_status(self._fifo_status_locked())
        return SmStatus.SUCCESS, st_bytes + bytes(rx_batch)

    def _handle_command_locked(self, op: int, payload: bytes) -> tuple[int, bytes]:
        handlers: dict[int, Callable[[bytes], tuple[int, bytes]]] = {
            Opcode.ECHO: self._cmd_echo_locked,
            Opcode.GET_DEVICE_INFO: lambda _p: (
                SmStatus.SUCCESS,
                struct.pack("<IIIIBB", 123456, 42, 0x0100, 0x1070, 2, 0),
            ),
            Opcode.INIT_APP: lambda _p: (SmStatus.SUCCESS, b""),
            Opcode.SET_CONFIG_0: lambda _p: (SmStatus.SUCCESS, b""),
            Opcode.SET_CONFIG_1: lambda _p: (SmStatus.SUCCESS, b""),
            Opcode.SET_CONFIG_2: lambda _p: (
                SmStatus.SUCCESS,
                encode_fifo_status(self._fifo_status_locked()),
            ),
            Opcode.READ_VOLTAGES: lambda _p: (SmStatus.SUCCESS, struct.pack("<HH", 12800, 0)),
            Opcode.CLEAR_FIFO_V2: self._cmd_clear_fifo_locked,
            Opcode.CAN_SHUTTLE: self._cmd_can_shuttle_locked,
        }
        handler = handlers.get(op)
        if handler is None:
            return SmStatus.UNSUPPORTED, b""
        return handler(payload)

    def write(self, endpoint: int, data: bytes, timeout: int | None = None) -> int:
        _ = (endpoint, timeout)
        if self.usb_roundtrip_delay_s > 0.0:
            time.sleep(self.usb_roundtrip_delay_s)
        with self.lock:
            if self.write_errors:
                raise self.write_errors.popleft()
            op, length = decode_packet_header(data[:HEADER_SIZE])
            payload = bytes(data[HEADER_SIZE : HEADER_SIZE + length])
            status, resp = self._handle_command_locked(op, payload)
            self._enqueue_reply_locked(status, resp)
            return len(data)

    def read(self, endpoint: int, size_or_buffer: int, timeout: int | None = None) -> bytes:
        _ = (endpoint, timeout)
        with self.lock:
            self.read_sizes_requested.append(int(size_or_buffer))
            if self.read_errors:
                raise self.read_errors.popleft()
            if not self.pending_reads:
                raise TimeoutError("mock USB bulk IN timed out")
            chunk = self.pending_reads.popleft()
            if len(chunk) > size_or_buffer:
                self.pending_reads.appendleft(chunk[size_or_buffer:])
                return chunk[:size_or_buffer]
            return chunk


class TestBatchTimestampPacer:
    def test_distributes_batch_evenly_across_poll_window_without_duplicates(self):
        now_mono = [100.0]
        now_wall = [1_700_000_000.0]
        pacer = CanBatchTimestampPacer(
            clock=lambda: now_mono[0],
            wall_clock=lambda: now_wall[0],
        )

        # Empty initial poll establishes prev_poll_mono = 100.000
        assert pacer.stamp_batch(0, [], bitrate=500_000) == []

        # Batch 1 arrives 7.6 ms later with 19 frames (mean 0.400 ms/frame).
        now_mono[0] = 100.0076
        now_wall[0] = 1_700_000_000.0076
        raw_batch_1 = [Sm2CanFrame(0x180, bytes([i])) for i in range(19)]
        b1 = pacer.stamp_batch(0, raw_batch_1, bitrate=500_000)
        assert len(b1) == 19
        monos_1 = [f.monotonic_s for f in b1]
        assert all(m is not None for m in monos_1)
        m1 = [float(m) for m in monos_1 if m is not None]
        assert m1[0] == pytest.approx(100.0004, abs=1e-9)
        assert m1[-1] == pytest.approx(100.0076, abs=1e-9)
        assert len(set(m1)) == 19
        assert all(b > a for a, b in itertools.pairwise(m1))

        # Batch 2 arrives 4.0 ms later with 10 frames -> uniform 0.400 ms step across boundary.
        now_mono[0] = 100.0116
        now_wall[0] = 1_700_000_000.0116
        raw_batch_2 = [Sm2CanFrame(0x181, bytes([i])) for i in range(10)]
        b2 = pacer.stamp_batch(0, raw_batch_2, bitrate=500_000)
        m2 = [float(f.monotonic_s) for f in b2 if f.monotonic_s is not None]
        combined = m1 + m2
        deltas = [b - a for a, b in itertools.pairwise(combined)]
        assert all(d == pytest.approx(0.0004, abs=1e-9) for d in deltas)
        # Wall timestamps match monotonic steps exactly.
        walls = [f.timestamp_s for f in b1 + b2]
        assert len(set(walls)) == 29
        assert all(b > a for a, b in itertools.pairwise(walls))

    def test_empty_polls_preserve_genuine_bus_silence(self):
        now_mono = [10.0]
        pacer = CanBatchTimestampPacer(
            clock=lambda: now_mono[0],
            wall_clock=lambda: 1000.0 + now_mono[0],
        )
        # First frame at t=10.000
        f0 = pacer.stamp_batch(0, [Sm2CanFrame(0x100, b"\x01")], bitrate=500_000)[0]
        assert f0.monotonic_s == pytest.approx(10.0)

        # Bus is silent for 200 ms while empty polls run every 2 ms.
        for step in range(1, 100):
            now_mono[0] = 10.0 + step * 0.002
            assert pacer.stamp_batch(0, [], bitrate=500_000) == []

        # Two frames arrive at t=10.200 (prev empty poll was at 10.198).
        now_mono[0] = 10.200
        burst = pacer.stamp_batch(
            0, [Sm2CanFrame(0x100, b"\x02"), Sm2CanFrame(0x100, b"\x03")], bitrate=500_000
        )
        assert burst[0].monotonic_s == pytest.approx(10.199)
        assert burst[1].monotonic_s == pytest.approx(10.200)
        # Real 199 ms bus pause is preserved faithfully.
        assert (burst[0].monotonic_s or 0.0) - (f0.monotonic_s or 0.0) == pytest.approx(0.199)

    def test_first_batch_stale_gap_status_events_and_ntp_step_immunity(self, monkeypatch):
        # First batch without prior poll uses bounded bitrate spacing ending at now_mono.
        mono_val = [50.0]
        wall_val = [1_700_000_000.0]
        monkeypatch.setattr(time, "time", lambda: wall_val[0])
        pacer = CanBatchTimestampPacer(clock=lambda: mono_val[0], wall_clock=time.time)

        raw = [
            Sm2CanFrame(0x200, b"\x00" * 8),
            Sm2CanFrame(
                0x7E0, bytes([0, int(CanStatusEventType.ISOTP_TX_DONE)]), is_status_event=True
            ),
            Sm2CanFrame(0x200, b"\x01" * 8),
            Sm2CanFrame(0x200, b"\x02" * 8),
        ]
        stamped = pacer.stamp_batch(0, raw, bitrate=500_000)
        # Status frame sits at t_now without skewing bus frame spacing.
        assert stamped[1].monotonic_s == pytest.approx(50.0)
        bus_monos = [float(stamped[i].monotonic_s or 0.0) for i in (0, 2, 3)]
        assert bus_monos[-1] == pytest.approx(50.0)
        assert bus_monos[0] == pytest.approx(50.0 - 2 * (120.0 / 500_000), abs=1e-9)
        assert bus_monos[0] < bus_monos[1] < bus_monos[2]

        # Simulate NTP backward wall-clock jump of -30 seconds while monotonic advances +5 ms.
        mono_val[0] = 50.005
        wall_val[0] -= 30.0
        next_batch = pacer.stamp_batch(
            0, [Sm2CanFrame(0x200, b"\x03" * 8), Sm2CanFrame(0x200, b"\x04" * 8)], bitrate=500_000
        )
        assert next_batch[0].timestamp_s > stamped[3].timestamp_s
        assert next_batch[1].timestamp_s == pytest.approx(stamped[3].timestamp_s + 0.005, abs=1e-9)

        # Stale 10-second ad-hoc gap does not spread 2 frames across 10 seconds.
        mono_val[0] = 60.005
        late = pacer.stamp_batch(
            0, [Sm2CanFrame(0x200, b"\x05" * 8), Sm2CanFrame(0x200, b"\x06" * 8)], bitrate=500_000
        )
        spread = (late[1].monotonic_s or 0.0) - (late[0].monotonic_s or 0.0)
        assert 0.0 < spread <= 0.001

        # Frozen clock does not invent future timestamps.
        frozen = pacer.stamp_batch(
            0, [Sm2CanFrame(0x200, b"\x07"), Sm2CanFrame(0x200, b"\x08")], bitrate=500_000
        )
        assert frozen[0].monotonic_s == pytest.approx(60.005)
        assert frozen[1].monotonic_s == pytest.approx(60.005)

    def test_high_res_monotonic_clock_anchors_perf_counter_when_monotonic_is_coarse(
        self, monkeypatch
    ):
        class _ClockInfo:
            def __init__(self, resolution: float) -> None:
                self.resolution = resolution

        perf_samples = iter([10.0, 10.0004, 10.0008])
        monkeypatch.setattr(
            time,
            "get_clock_info",
            lambda name: _ClockInfo(0.015625 if name == "monotonic" else 1e-7),
        )
        monkeypatch.setattr(time, "monotonic", lambda: 500.0)
        monkeypatch.setattr(time, "perf_counter", lambda: next(perf_samples))

        clock = high_res_monotonic_clock()
        assert clock() == pytest.approx(500.0004)
        assert clock() == pytest.approx(500.0008)

        # High-resolution native time.monotonic() is returned untouched.
        monkeypatch.setattr(time, "get_clock_info", lambda _name: _ClockInfo(1e-6))
        assert high_res_monotonic_clock() is time.monotonic


class TestUsbIoErrorRecoveryAndSingleRead:
    def test_errno5_bulk_out_on_can_rx_poll_recovers_transparently(self):
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        dev.configure_can(bitrate=500_000, pins=(6, 14))

        fw.push_rx_frame(0, Sm2CanFrame(0x180, b"\x11\x22\x33"))
        fw.write_errors.append(_MockUsbError("Input/Output Error", errno=5, backend_error_code=-1))

        _status, frames = dev.can_shuttle(0, (), max_rx_frames=255)
        assert len(frames) == 1
        assert frames[0].arbitration_id == 0x180
        assert frames[0].data == b"\x11\x22\x33"
        assert tr.recovered_io_errors == 1
        assert fw.halt_clears >= 2
        assert fw.echo_calls >= 1

    def test_errno5_bulk_in_with_stale_pipe_bytes_recovers_without_corruption(self):
        fw = _StreamingMockFirmware(single_packet_replies=False)
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        dev.configure_can(bitrate=500_000, pins=(6, 14))

        # Queue stale partial garbage on Bulk IN and inject Errno 5 on first read.
        fw.pending_reads.append(b"\xff\xee\xdd\xcc" * 8)
        fw.read_errors.append(_MockUsbError("Input/Output Error", errno=5, backend_error_code=-1))
        fw.push_rx_frame(0, Sm2CanFrame(0x222, b"\xaa\xbb"))

        # Interrupted Bulk IN discards stale/corrupted bytes, recovers via 0x86, and
        # completes cleanly without protocol desync or disconnect.
        _status, _frames = dev.can_shuttle(0, (), max_rx_frames=255)
        assert tr.recovered_io_errors == 1

        # Subsequent frame arrives intact with zero framing corruption.
        fw.push_rx_frame(0, Sm2CanFrame(0x223, b"\xcc\xdd"))
        _status2, frames2 = dev.can_shuttle(0, (), max_rx_frames=255)
        assert len(frames2) == 1
        assert frames2[0].arbitration_id == 0x223
        assert frames2[0].data == b"\xcc\xdd"

    def test_epipe_on_read_vbatt_recovers_and_tx_errno5_does_not_double_send(self):
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        dev.configure_can(bitrate=500_000, pins=(6, 14))

        # Idempotent 0x20 READ_VOLTAGES recovers transparently from EPIPE (-9).
        fw.write_errors.append(_MockUsbError("Pipe error", errno=32, backend_error_code=-9))
        assert dev.read_vbatt() == pytest.approx(12.8)
        assert tr.recovered_io_errors == 1

        # Non-idempotent CAN TX 0x1C recovers the pipe but MUST NOT silently double-send TX.
        fw.write_errors.append(_MockUsbError("Input/Output Error", errno=5, backend_error_code=-1))
        with pytest.raises(Sm2UsbIoError, match="pipe recovered") as exc_info:
            dev.send_can_frames(0, [Sm2CanFrame(0x7E0, b"\x02\x3e\x00")])
        assert exc_info.value.errno == 5
        assert exc_info.value.backend_error_code == -1
        assert exc_info.value.recovered is True
        assert fw.sent_can_frames == []
        assert tr.recovered_io_errors == 2

        # Pipe remains usable immediately after TX I/O recovery.
        fw.push_rx_frame(0, Sm2CanFrame(0x7E8, b"\x02\x7e\x00"))
        _st, rx = dev.can_shuttle(0)
        assert len(rx) == 1
        assert rx[0].arbitration_id == 0x7E8

    def test_unrecoverable_errno5_and_enodev_disconnect_cleanly(self):
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        dev.configure_can(bitrate=500_000, pins=(6, 14))

        # Persistent Errno 5 during recovery -> Sm2DisconnectedError with recovery guidance.
        fw.write_errors.append(_MockUsbError("Input/Output Error", errno=5, backend_error_code=-1))
        fw.fail_echo_forever = True
        with pytest.raises(Sm2DisconnectedError, match="USB pipe recovery failed"):
            dev.can_shuttle(0)

        # Physical unplug ENODEV fails immediately without running echo recovery.
        fw2 = _StreamingMockFirmware()
        tr2 = Sm2UsbTransport(fw2, sleep=lambda _s: None)
        dev2 = Sm2Device(tr2, sleep=lambda _s: None)
        dev2.configure_can(bitrate=500_000, pins=(6, 14))
        echo_before = fw2.echo_calls
        fw2.write_errors.append(_MockUsbError("No such device", errno=19, backend_error_code=-4))
        with pytest.raises(Sm2DisconnectedError, match="disconnected"):
            dev2.can_shuttle(0)
        assert fw2.echo_calls == echo_before

    def test_single_bulk_in_read_for_can_shuttle_leftover_and_suart_fallback(self):
        fw = _StreamingMockFirmware(single_packet_replies=True)
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        dev.configure_can(bitrate=500_000, pins=(6, 14))

        for i in range(10):
            fw.push_rx_frame(0, Sm2CanFrame(0x100 + i, bytes([i]) * 8))

        fw.read_sizes_requested.clear()
        _st, frames = dev.can_shuttle(0, (), max_rx_frames=255)
        assert len(frames) == 10
        # Entire 184-byte reply fetched in a single Bulk IN transfer instead of 64B + tail.
        assert len(fw.read_sizes_requested) == 1
        assert fw.read_sizes_requested[0] >= HEADER_SIZE + MAX_PAYLOAD_SIZE

        # Enabling SUART reverts 0x1C to 64-byte header-first reads (0xFE SUART can align to 64B).
        dev.configure_kline(baudrate=10400)
        fw.read_sizes_requested.clear()
        dev.can_shuttle(0, (), max_rx_frames=255)
        assert fw.read_sizes_requested[0] == DEFAULT_USB_CHUNK_SIZE

        # Disabling SUART (and keeping ASYNC_EVENTS off) re-enables single-read fast path.
        dev.disable_kline()
        assert not (dev.config.global_flags & GlobalFlags.ASYNC_EVENTS)
        fw.read_sizes_requested.clear()
        dev.can_shuttle(0, (), max_rx_frames=255)
        assert fw.read_sizes_requested[0] >= HEADER_SIZE + MAX_PAYLOAD_SIZE

        # Defensive leftover preservation when two packets arrive back-to-back in one read.
        pkt1 = encode_packet(
            Opcode.ASYNC_EVENT,
            struct.pack("<BBH", AsyncEventType.CAN_RX, 0, 16)
            + encode_can_frame_record(Sm2CanFrame(0x333, b"\x01\x02"), include_bus_idx=True),
        )
        pkt2 = encode_packet(SmStatus.SUCCESS, encode_fifo_status(FifoStatus(can0_tx_free=64)))
        fw.pending_reads.append(pkt1 + pkt2)
        orig_write = fw.write
        fw.write = lambda endpoint, data, timeout=None: len(data)  # type: ignore[method-assign]
        try:
            _st2, rx2 = dev.can_shuttle(0)
        finally:
            fw.write = orig_write  # type: ignore[method-assign]
        assert len(rx2) == 1
        assert rx2[0].arbitration_id == 0x333

    def test_pyusb_reusable_buffer_read_path(self):
        replies: deque[bytes] = deque()
        used_array_buffers = 0

        def _fake_write(_ep: int, data: Any, timeout: int | None = None) -> int:
            _ = timeout
            raw = bytes(data)
            op, length = decode_packet_header(raw[:HEADER_SIZE])
            payload = raw[HEADER_SIZE : HEADER_SIZE + length]
            if op == Opcode.ECHO:
                replies.append(encode_packet(SmStatus.SUCCESS, payload))
            elif op == Opcode.CAN_SHUTTLE:
                body = encode_fifo_status(FifoStatus(can0_tx_free=64)) + (
                    encode_can_frame_record(Sm2CanFrame(0x444, b"\xca\xfe"))
                )
                replies.append(encode_packet(SmStatus.SUCCESS, body))
            return len(raw)

        def _fake_read(_ep: int, size_or_buffer: Any, timeout: int | None = None) -> Any:
            nonlocal used_array_buffers
            _ = timeout
            chunk = replies.popleft()
            if isinstance(size_or_buffer, array.array):
                used_array_buffers += 1
                size_or_buffer[: len(chunk)] = array.array("B", chunk)
                return len(chunk)
            return chunk

        fake_dev: Any = object.__new__(usb.core.Device)
        fake_dev._finalizer = lambda: None
        fake_dev.write = _fake_write
        fake_dev.read = _fake_read
        tr = Sm2UsbTransport(fake_dev, sleep=lambda _s: None)
        assert tr.ping(b"ABCD")
        resp = tr.transact(Opcode.CAN_SHUTTLE, struct.pack("<BH", 0, 255))
        assert len(resp) == 36
        assert used_array_buffers == 2


def _run_500k_bus_producer(
    fw: _StreamingMockFirmware,
    bus_idx: int,
    total_frames: int,
    done_event: threading.Event,
) -> None:
    """Inject 5 frames every 2 ms (~2,500 frames/s) into ``fw``."""
    next_t = time.monotonic()
    seq = 0
    while seq < total_frames:
        for _ in range(5):
            if seq >= total_frames:
                break
            fw.push_rx_frame(
                bus_idx,
                Sm2CanFrame(0x180 + (seq % 8), struct.pack("<II", seq, 0xA5A5A5A5)),
            )
            seq += 1
        next_t += 0.002
        now = time.monotonic()
        if next_t > now:
            time.sleep(next_t - now)
        elif now - next_t > 0.01:
            # Avoid synthetic burst faster than 500 kbps wire physics after OS preemption.
            next_t = now
    done_event.set()


def _drain_stream_until_disconnect(stream: Sm2CanStream, timeout_s: float = 2.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        stream.recv_batch(max_frames=16, timeout_s=0.2)


class TestSm2CanStream:
    def test_sustained_high_rate_streaming_with_concurrent_tx_and_consumer_stalls(self):
        # Simulate 500 kbps (~2,500 frames/s) over 0.4 s = 1,000 frames into a 256-frame HW FIFO,
        # while a consumer stalls periodically and concurrent Live Tuning TX bursts run.
        fw = _StreamingMockFirmware(hw_rx_fifo_capacity=256, usb_roundtrip_delay_s=0.0004)
        tr = Sm2UsbTransport(fw)
        dev = Sm2Device(tr)
        bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))

        total_rx_target = 1000
        tx_target = 25
        producer_done = threading.Event()
        received: list[Sm2CanFrame] = []
        tx_errors: list[BaseException] = []

        with dev.open_can_stream(bus_idx, max_rx_frames=255, idle_poll_interval_s=0.001) as stream:
            assert stream.is_running
            prod = threading.Thread(
                target=_run_500k_bus_producer,
                args=(fw, bus_idx, total_rx_target, producer_done),
            )

            def _tx_sender() -> None:
                try:
                    for idx in range(tx_target):
                        stream.send(
                            Sm2CanFrame(0x7E0, bytes([0x23, idx & 0xFF, 0, 0, 0, 0, 0, 0])),
                            timeout_s=1.0,
                        )
                        if idx % 5 == 0:
                            time.sleep(0.005)
                except BaseException as exc:  # noqa: BLE001
                    tx_errors.append(exc)

            tx_thread = threading.Thread(target=_tx_sender)
            prod.start()
            tx_thread.start()

            deadline = time.monotonic() + 5.0
            stall_count = 0
            while len(received) < total_rx_target and time.monotonic() < deadline:
                received.extend(stream.recv_batch(max_frames=128, timeout_s=0.1))
                if stall_count < 3 and len(received) >= (stall_count + 1) * 250:
                    stall_count += 1
                    time.sleep(0.04)

            prod.join(timeout=3.0)
            tx_thread.join(timeout=3.0)
            stats = stream.stats()

        assert producer_done.is_set()
        assert tx_errors == []
        assert fw.hw_rx_fifo_overflows == 0
        assert stats.rx_queue_drops == 0
        assert stats.tx_frame_count == tx_target
        assert len(fw.sent_can_frames) == tx_target
        assert len(received) == total_rx_target

        seqs = [struct.unpack_from("<I", f.data, 0)[0] for f in received]
        assert seqs == list(range(total_rx_target))
        monos = [float(f.monotonic_s) for f in received if f.monotonic_s is not None]
        assert len(monos) == total_rx_target
        assert all(b >= a for a, b in itertools.pairwise(monos))
        assert len(set(monos)) > int(total_rx_target * 0.95)
        assert stats.max_poll_gap_s < 0.1
        dev.close()

    def test_stream_recovers_from_rx_and_tx_errno5_and_escalates_terminal_disconnect(self):
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))

        with dev.open_can_stream(
            bus_idx,
            idle_poll_interval_s=0.001,
            max_consecutive_transient=3,
        ) as stream:
            # 1. Transient Errno 5 during RX poll recovers seamlessly.
            fw.write_errors.append(
                _MockUsbError("Input/Output Error", errno=5, backend_error_code=-1)
            )
            fw.push_rx_frame(bus_idx, Sm2CanFrame(0x111, b"\x01"))
            f1 = stream.recv(timeout_s=1.0)
            assert f1 is not None
            assert f1.arbitration_id == 0x111
            assert stream.stats().recovered_io_errors >= 1

            # 2. Transient Errno 5 during TX raises recovered Sm2UsbIoError to TX caller,
            #    while RX stream remains alive and delivers subsequent frames.
            fw.write_errors.append(
                _MockUsbError("Input/Output Error", errno=5, backend_error_code=-1)
            )
            with pytest.raises(Sm2UsbIoError) as tx_err:
                stream.send(Sm2CanFrame(0x7E0, b"\x02\x3e\x00"), timeout_s=1.0)
            assert tx_err.value.recovered is True

            fw.push_rx_frame(bus_idx, Sm2CanFrame(0x112, b"\x02"))
            f2 = stream.recv(timeout_s=1.0)
            assert f2 is not None
            assert f2.arbitration_id == 0x112

            # 3. Unrecoverable disconnect buffers already-received frames, then raises on recv.
            fw.push_rx_frame(bus_idx, Sm2CanFrame(0x113, b"\x03"))
            f3 = stream.recv(timeout_s=1.0)
            assert f3 is not None
            assert f3.arbitration_id == 0x113

            fw.fail_echo_forever = True
            fw.write_errors.append(
                _MockUsbError("Input/Output Error", errno=5, backend_error_code=-1)
            )
            with pytest.raises(Sm2DisconnectedError, match="USB pipe recovery failed"):
                _drain_stream_until_disconnect(stream)
        dev.close()

    def test_stream_tx_backpressure_flush_rx_drops_and_device_close_cleanup(self):
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))

        stream = dev.open_can_stream(
            bus_idx,
            rx_queue_size=4,
            idle_poll_interval_s=0.001,
        )
        assert isinstance(stream, Sm2CanStream)

        # Overflow small host rx_queue_size=4 -> keeps newest 4 frames and counts drops.
        for i in range(10):
            fw.push_rx_frame(bus_idx, Sm2CanFrame(0x300 + i, bytes([i])))
        deadline = time.monotonic() + 1.0
        while stream.stats().rx_frame_count < 10 and time.monotonic() < deadline:
            time.sleep(0.002)
        assert stream.stats().rx_queue_drops == 6
        kept = stream.recv_batch(max_frames=10, timeout_s=0.1)
        assert [f.arbitration_id for f in kept] == [0x306, 0x307, 0x308, 0x309]

        # Flush clears queued frames cleanly.
        fw.push_rx_frame(bus_idx, Sm2CanFrame(0x399, b"\xff"))
        time.sleep(0.01)
        stream.flush()
        assert stream.recv_batch(max_frames=10, timeout_s=0.0) == []

        # TX backpressure times out cleanly without killing RX when tx_free stays 0.
        fw.can0_tx_free_override = 0
        # Wait for one shuttle to observe tx_free == 0.
        shuttles_before = stream.stats().shuttle_count
        while stream.stats().shuttle_count <= shuttles_before + 1:
            time.sleep(0.002)
        with pytest.raises(Sm2TimeoutError, match="TX FIFO full"):
            stream.send(Sm2CanFrame(0x7E0, b"\x01\x02"), timeout_s=0.05)

        # Restoring tx_free allows subsequent TX to succeed immediately.
        fw.can0_tx_free_override = 64
        stream.send(Sm2CanFrame(0x7E0, b"\x03\x04"), timeout_s=0.5)
        assert fw.sent_can_frames[-1][1].data == b"\x03\x04"

        # Closing Sm2Device closes any active stream cleanly without leaking threads.
        dev.close()
        assert not stream.is_running

    def test_smndis_discard_mode_fails_closed_on_errno5_without_pipe_recovery(self):
        fw = _StreamingMockFirmware()
        closed_calls = []
        tr = Sm2UsbTransport(
            fw,
            close_device=lambda: closed_calls.append(True),
            discard_on_incomplete_exchange=True,
            sleep=lambda _s: None,
        )
        fw.write_errors.append(_MockUsbError("Input/Output Error", errno=5, backend_error_code=-1))
        with pytest.raises(Sm2DisconnectedError, match="exchange incomplete"):
            tr.transact(Opcode.CAN_SHUTTLE, struct.pack("<BH", 0, 255))
        assert closed_calls == [True]
        assert fw.halt_clears == 0
        assert fw.echo_calls == 0

    def test_stream_coalesces_concurrent_tx_submissions_into_single_shuttle(self):
        fw = _StreamingMockFirmware(usb_roundtrip_delay_s=0.005)
        tr = Sm2UsbTransport(fw)
        dev = Sm2Device(tr)
        bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))

        with dev.open_can_stream(bus_idx, idle_poll_interval_s=0.001) as stream:
            barrier = threading.Barrier(4)
            errs: list[BaseException] = []

            def _send_one(idx: int) -> None:
                try:
                    barrier.wait(timeout=2.0)
                    stream.send(Sm2CanFrame(0x7E0, bytes([idx]) * 8), timeout_s=1.0)
                except BaseException as exc:  # noqa: BLE001
                    errs.append(exc)

            threads = [threading.Thread(target=_send_one, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=3.0)

        assert errs == []
        assert len(fw.sent_can_frames) == 4
        # At least two concurrent sends rode together in a single 0x1C shuttle.
        assert max(fw.tx_shuttle_batch_sizes) >= 2
        dev.close()

    def test_transport_timeout_resyncs_full_4kb_stale_pipe_and_escalates_dead_adapter(self):
        fw = _StreamingMockFirmware(single_packet_replies=False)
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        dev.configure_can(bitrate=500_000, pins=(6, 14))
        # Force 64-byte Bulk IN chunks (as when ASYNC_EVENTS or SUART is enabled).
        tr.set_can_shuttle_single_read(enabled=False)

        # Queue 4096 bytes (> 8*64=512B) of stale bytes after a Bulk IN timeout.
        fw.read_errors.append(TimeoutError("mock USB bulk IN timed out"))
        fw.pending_reads.append(b"\xaa" * 4096)
        with pytest.raises(Sm2TimeoutError):
            dev.can_shuttle(0)
        assert tr.recovered_io_errors == 0
        assert fw.echo_calls >= 1

        # Pipe is fully drained and synchronized: next frame arrives intact.
        fw.push_rx_frame(0, Sm2CanFrame(0x321, b"\xde\xad"))
        _st, frames = dev.can_shuttle(0)
        assert [(f.arbitration_id, f.data) for f in frames] == [(0x321, b"\xde\xad")]

        # If echo recovery also fails after a timeout, escalate to Sm2DisconnectedError.
        fw.fail_echo_forever = True
        fw.read_errors.append(TimeoutError("mock USB bulk IN timed out"))
        with pytest.raises(Sm2DisconnectedError, match="USB pipe recovery failed"):
            dev.can_shuttle(0)
        dev.close()

    def test_stream_repeated_timeouts_escalate_to_disconnected(self):
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))

        def _always_timeout(*_args: Any, **_kwargs: Any) -> Any:
            raise Sm2TimeoutError("SM2 USB bulk IN timed out")

        dev.can_shuttle = _always_timeout  # type: ignore[method-assign]

        with dev.open_can_stream(
            bus_idx,
            idle_poll_interval_s=0.001,
            max_consecutive_transient=2,
        ) as stream:
            with pytest.raises(Sm2DisconnectedError, match="timed out repeatedly"):
                _drain_stream_until_disconnect(stream)
            assert stream.stats().transient_timeouts == 2
        dev.close()

    def test_stream_invariants_disable_can_and_flush_epoch_race(self):
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))

        # Disabled bus and duplicate active stream on the same bus are rejected.
        with pytest.raises(Sm2InvalidParameterError, match="not enabled"):
            dev.open_can_stream(1)

        stream = dev.open_can_stream(bus_idx, idle_poll_interval_s=0.001)
        with pytest.raises(Sm2InvalidParameterError, match="already has an active"):
            dev.open_can_stream(bus_idx)

        # In-flight pre-flush batch tagged with an old epoch is dropped after flush().
        old_epoch = stream._flush_epoch
        stream.flush()
        assert stream._flush_epoch == old_epoch + 1
        assert stream._enqueue_rx_frames([Sm2CanFrame(0x555, b"\x00")], epoch=old_epoch) == 0
        assert stream.recv_batch(max_frames=8, timeout_s=0.0) == []

        # disable_can() cleanly closes active streams for that bus without deadlocking.
        dev.disable_can(bus_idx)
        assert not stream.is_running
        dev.close()

    def test_configure_can_and_disable_can_preserve_monotonic_floor(self):
        now_mono = [100.0]
        now_wall = [1_700_000_000.0]
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(
            fw,
            clock=lambda: now_mono[0],
            wall_clock=lambda: now_wall[0],
            sleep=lambda _s: None,
        )
        dev = Sm2Device(
            tr,
            clock=lambda: now_mono[0],
            wall_clock=lambda: now_wall[0],
            sleep=lambda _s: None,
        )
        bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))
        fw.push_rx_frame(bus_idx, Sm2CanFrame(0x100, b"\x01" * 8))
        _st1, b1 = dev.can_shuttle(bus_idx)
        assert b1[0].monotonic_s == pytest.approx(100.0)

        # Reconfigure filters and receive 20 frames only 2 ms later (nominal spread > 2 ms).
        dev.configure_can(bitrate=500_000, pins=(6, 14))
        now_mono[0] = 100.002
        now_wall[0] = 1_700_000_000.002
        for i in range(20):
            fw.push_rx_frame(bus_idx, Sm2CanFrame(0x101, bytes([i]) * 8))
        _st2, b2 = dev.can_shuttle(bus_idx)
        assert len(b2) == 20
        assert all((f.monotonic_s or 0.0) >= 100.0 for f in b2)
        assert all(f.timestamp_s >= b1[0].timestamp_s for f in b2)
        assert all(
            (b.monotonic_s or 0.0) > (a.monotonic_s or 0.0) for a, b in itertools.pairwise(b2)
        )

        # disable_can + re-configure also preserves monotonic floor.
        dev.disable_can(bus_idx)
        dev.configure_can(bitrate=500_000, pins=(6, 14))
        now_mono[0] = 100.003
        now_wall[0] = 1_700_000_000.003
        for i in range(10):
            fw.push_rx_frame(bus_idx, Sm2CanFrame(0x102, bytes([i]) * 8))
        _st3, b3 = dev.can_shuttle(bus_idx)
        assert all((f.monotonic_s or 0.0) >= 100.002 for f in b3)
        assert all(f.timestamp_s >= b2[-1].timestamp_s for f in b3)
        dev.close()

    def test_stream_respects_tx_backpressure_when_tx_free_zero_from_start(self):
        fw = _StreamingMockFirmware()
        fw.can0_tx_free_override = 0
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))

        with dev.open_can_stream(bus_idx, idle_poll_interval_s=0.001) as stream:
            with pytest.raises(Sm2TimeoutError, match="TX FIFO full"):
                stream.send(Sm2CanFrame(0x7E0, b"\x01\x02"), timeout_s=0.05)
            assert fw.sent_can_frames == []
            assert stream.is_running

            fw.can0_tx_free_override = 16
            stream.send(Sm2CanFrame(0x7E0, b"\x03\x04"), timeout_s=0.5)
            assert len(fw.sent_can_frames) == 1
            assert fw.sent_can_frames[0][1].data == b"\x03\x04"
        dev.close()

    def test_open_shares_single_clock_across_transport_device_pacer_and_stream(self, monkeypatch):
        class _ClockInfo:
            def __init__(self, resolution: float) -> None:
                self.resolution = resolution

        fw = _StreamingMockFirmware()
        monkeypatch.setattr(
            time,
            "get_clock_info",
            lambda name: _ClockInfo(0.015625 if name == "monotonic" else 1e-7),
        )
        monkeypatch.setattr("nulz_sm2.transport.find_sm2_usb_devices", lambda **_kw: [fw])
        monkeypatch.setattr("nulz_sm2.transport._claim_usb_device", lambda _d: (0, 0x02, 0x81, 64))
        monkeypatch.setattr("usb.util.release_interface", lambda _d, _i: None)
        monkeypatch.setattr("usb.util.dispose_resources", lambda _d: None)

        dev = Sm2Device.open()
        try:
            bus_idx = dev.configure_can(bitrate=500_000, pins=(6, 14))
            with dev.open_can_stream(bus_idx, idle_poll_interval_s=0.001) as stream:
                assert isinstance(dev.transport, Sm2UsbTransport)
                assert dev.monotonic_clock is dev.transport._clock
                assert dev.monotonic_clock is dev._can_ts_pacer._clock
                assert dev.monotonic_clock is stream._clock
        finally:
            dev.close()

        # Custom clock passed to Sm2Device is also inherited by open_can_stream().
        custom_t = [42.0]
        custom_clock = lambda: custom_t[0]  # noqa: E731
        tr2 = Sm2UsbTransport(fw, clock=custom_clock, sleep=lambda _s: None)
        dev2 = Sm2Device(tr2, clock=custom_clock, sleep=lambda _s: None)
        bus2 = dev2.configure_can(bitrate=500_000, pins=(6, 14))
        with dev2.open_can_stream(bus2, idle_poll_interval_s=0.001) as stream2:
            assert stream2._clock is custom_clock
        dev2.close()

    def test_pipe_recovery_budget_and_stream_send_waits_for_recovery_outcome(self):
        fw = _StreamingMockFirmware()
        now = [100.0]

        def _adv_sleep(dt: float) -> None:
            now[0] += dt

        tr = Sm2UsbTransport(
            fw,
            pipe_recovery_budget_s=0.12,
            clock=lambda: now[0],
            sleep=_adv_sleep,
        )
        fw.fail_echo_forever = True
        start = now[0]
        assert tr.recover_pipe(retries=10, retry_delay_s=0.05) is False
        # Stopped at the recovery budget instead of running all 10 retries.
        assert now[0] - start <= 0.15
        assert fw.echo_calls <= 3

        # Stream send() waits past slow pipe recovery and surfaces Sm2DisconnectedError,
        # not a premature Sm2TimeoutError.
        fw2 = _StreamingMockFirmware()
        tr2 = Sm2UsbTransport(fw2, pipe_recovery_budget_s=0.3)
        dev2 = Sm2Device(tr2)
        bus2 = dev2.configure_can(bitrate=500_000, pins=(6, 14))

        orig_recover = tr2._recover_pipe_locked

        def _slow_failed_recover(**kwargs: Any) -> bool:
            time.sleep(0.25)
            return orig_recover(**kwargs)

        tr2._recover_pipe_locked = _slow_failed_recover  # type: ignore[method-assign]
        with dev2.open_can_stream(
            bus2,
            idle_poll_interval_s=0.001,
            shuttle_timeout_s=0.15,
        ) as stream:
            fw2.fail_echo_forever = True
            fw2.write_errors.append(
                _MockUsbError("Input/Output Error", errno=5, backend_error_code=-1)
            )
            with pytest.raises(Sm2DisconnectedError, match="USB pipe recovery failed"):
                stream.send(Sm2CanFrame(0x7E0, b"\x02\x3e\x00"), timeout_s=0.05)
        dev2.close()

    def test_transact_retry_resyncs_on_timeout(self):
        # Idempotent 0x1C retry hitting Sm2TimeoutError must resync the pipe.
        fw = _StreamingMockFirmware(single_packet_replies=False)
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        dev.configure_can(bitrate=500_000, pins=(6, 14))
        tr.set_can_shuttle_single_read(enabled=False)

        orig_write = fw.write
        inject_retry_timeout = [True]

        def _write_with_retry_timeout(
            endpoint: int, data: bytes, timeout: int | None = None
        ) -> int:
            written = orig_write(endpoint, data, timeout=timeout)
            op, _length = decode_packet_header(data[:HEADER_SIZE])
            if op == Opcode.CAN_SHUTTLE and inject_retry_timeout[0]:
                inject_retry_timeout[0] = False
                fw.read_errors.append(TimeoutError("mock USB bulk IN timed out on retry"))
                fw.pending_reads.appendleft(b"\xbb" * 2048)
            return written

        fw.write = _write_with_retry_timeout  # type: ignore[method-assign]
        fw.write_errors.append(_MockUsbError("Input/Output Error", errno=5, backend_error_code=-1))
        with pytest.raises(Sm2TimeoutError):
            dev.can_shuttle(0)
        assert tr.recovered_io_errors == 1
        assert fw.echo_calls >= 2

        fw.push_rx_frame(0, Sm2CanFrame(0x401, b"\x11\x22"))
        _st, rx = dev.can_shuttle(0)
        assert [(f.arbitration_id, f.data) for f in rx] == [(0x401, b"\x11\x22")]

        # If recovery fails after timeout on retry, escalate to Sm2DisconnectedError.
        def _write_with_fatal_retry_timeout(
            endpoint: int, data: bytes, timeout: int | None = None
        ) -> int:
            written = orig_write(endpoint, data, timeout=timeout)
            op, _length = decode_packet_header(data[:HEADER_SIZE])
            if op == Opcode.CAN_SHUTTLE:
                fw.fail_echo_forever = True
                fw.read_errors.append(TimeoutError("mock USB bulk IN timed out on retry"))
            return written

        fw.write = _write_with_fatal_retry_timeout  # type: ignore[method-assign]
        fw.write_errors.append(_MockUsbError("Input/Output Error", errno=5, backend_error_code=-1))
        with pytest.raises(Sm2DisconnectedError, match="USB pipe recovery failed"):
            dev.can_shuttle(0)
        dev.close()

    def test_transact_retry_recovers_second_io_error(self):
        # Idempotent 0x1C retry hitting a second Sm2UsbIoError recovers the pipe and
        # raises Sm2UsbIoError(recovered=True) so Sm2CanStream stays alive.
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        bus = dev.configure_can(bitrate=500_000, pins=(6, 14))

        orig_write = fw.write
        fail_can_writes = [2]

        def _write_fail_can_only(endpoint: int, data: bytes, timeout: int | None = None) -> int:
            op, _length = decode_packet_header(data[:HEADER_SIZE])
            if op == Opcode.CAN_SHUTTLE and fail_can_writes[0] > 0:
                fail_can_writes[0] -= 1
                raise _MockUsbError("Input/Output Error", errno=5, backend_error_code=-1)
            return orig_write(endpoint, data, timeout=timeout)

        fw.write = _write_fail_can_only  # type: ignore[method-assign]
        with pytest.raises(Sm2UsbIoError, match="retry failed; USB pipe recovered") as err:
            dev.can_shuttle(bus)
        assert err.value.recovered is True
        assert tr.recovered_io_errors == 2

        with dev.open_can_stream(
            bus,
            idle_poll_interval_s=0.001,
            max_consecutive_transient=3,
        ) as stream:
            fail_can_writes[0] = 2
            fw.push_rx_frame(bus, Sm2CanFrame(0x402, b"\x33\x44"))
            frame = stream.recv(timeout_s=1.0)
            assert frame is not None
            assert frame.arbitration_id == 0x402
            assert stream.is_running
        dev.close()

    def test_configure_can_and_open_isotp_reject_active_can_stream(self):
        fw = _StreamingMockFirmware()
        tr = Sm2UsbTransport(fw, sleep=lambda _s: None)
        dev = Sm2Device(tr, sleep=lambda _s: None)
        bus0 = dev.configure_can(bitrate=500_000, pins=(6, 14))

        stream = dev.open_can_stream(bus0, idle_poll_interval_s=0.001)
        try:
            with pytest.raises(Sm2InvalidParameterError, match="active Sm2CanStream"):
                dev.configure_can(bitrate=500_000, pins=(6, 14))
            with pytest.raises(Sm2InvalidParameterError, match="active Sm2CanStream"):
                dev.open_isotp(pins=(6, 14), tx_id=0x7E0, rx_id=0x7E8)
            # Reconfiguring a different CAN bus remains allowed.
            assert dev.configure_can(bitrate=250_000, pins=(3, 11)) == 1
        finally:
            stream.close()

        # Once the stream is closed, reconfigure and open_isotp succeed.
        assert dev.configure_can(bitrate=500_000, pins=(6, 14)) == 0
        ch = dev.open_isotp(pins=(6, 14), tx_id=0x7E0, rx_id=0x7E8)
        assert ch.bus_idx == 0
        dev.close()
