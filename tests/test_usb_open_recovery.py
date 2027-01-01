"""Tests for bounded USB endpoint flush and device reset recovery on channel open."""

from __future__ import annotations

import struct
import threading
import time
from collections import deque
from typing import Any

import pytest
import usb.core

from nulz_sm2._usb_recovery import UsbRediscovery, capture_usb_device_identity
from nulz_sm2.can_bus import Sm2CanBus
from nulz_sm2.device import Sm2Device
from nulz_sm2.errors import Sm2DisconnectedError, SmStatus
from nulz_sm2.protocol import (
    HEADER_SIZE,
    AsyncEventType,
    FifoStatus,
    Opcode,
    Sm2CanFrame,
    decode_packet_header,
    encode_can_frame_record,
    encode_fifo_status,
    encode_packet,
)
from nulz_sm2.transport import DEFAULT_EP_IN, DEFAULT_EP_OUT, Sm2UsbTransport


class _FakeUsbError(usb.core.USBError):
    """Deterministic ``pyusb`` USBError carrying errno and libusb error code."""

    def __init__(
        self,
        message: str,
        *,
        error_code: int | None = None,
        errno: int | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, errno=errno)


class _RecoverableUsbDevice:
    """In-memory USB bulk device simulating stale endpoints, wedged state, and resets."""

    def __init__(
        self,
        *,
        serial_number: int = 168892296,
        bus: int | None = 1,
        address: int | None = 5,
        port_numbers: tuple[int, ...] | None = (1, 2),
        i_serial_number: int = 0,
        wedged_until_reset: bool = False,
        unpowered: bool = False,
    ) -> None:
        self.serial_number = serial_number
        self.bus = bus
        self.address = address
        self.port_numbers = port_numbers
        self.iSerialNumber = i_serial_number
        self.wedged_until_reset = wedged_until_reset
        self.unpowered = unpowered
        self.pending_reads: deque[bytes] = deque()
        self.infinite_garbage_until_reset = False
        self.write_errors: deque[Exception] = deque()
        self.read_errors: deque[Exception] = deque()
        self.reset_error: Exception | None = None
        self.clear_halt_calls: list[int] = []
        self.reset_calls = 0
        self.echo_tokens: list[bytes] = []
        self.ping_attempts = 0
        self.fail_echo_attempts = 0

    def clear_halt(self, ep: int) -> None:
        self.clear_halt_calls.append(ep)

    def reset(self) -> None:
        self.reset_calls += 1
        if self.reset_error is not None:
            raise self.reset_error
        self.wedged_until_reset = False
        self.infinite_garbage_until_reset = False
        self.pending_reads.clear()

    def _handle_command(self, op: int, payload: bytes) -> bytes | None:
        if op == Opcode.ECHO:
            self.ping_attempts += 1
            self.echo_tokens.append(payload)
            if self.unpowered or self.wedged_until_reset:
                return None
            if self.fail_echo_attempts > 0:
                self.fail_echo_attempts -= 1
                return None
            return encode_packet(SmStatus.SUCCESS, payload)
        replies: dict[int, bytes] = {
            Opcode.GET_DEVICE_INFO: encode_packet(
                SmStatus.SUCCESS,
                struct.pack("<IIIIBB", self.serial_number, 42, 0x0100, 0x1070, 2, 0),
            ),
            Opcode.INIT_APP: encode_packet(SmStatus.SUCCESS, b""),
            Opcode.SET_CONFIG_0: encode_packet(SmStatus.SUCCESS, b""),
            Opcode.SET_CONFIG_1: encode_packet(SmStatus.SUCCESS, b""),
            Opcode.SET_CONFIG_2: encode_packet(
                SmStatus.SUCCESS, encode_fifo_status(FifoStatus(can0_tx_free=128))
            ),
            Opcode.READ_VOLTAGES: encode_packet(SmStatus.SUCCESS, struct.pack("<HH", 12900, 0)),
        }
        return replies.get(op, encode_packet(SmStatus.UNSUPPORTED, b""))

    def write(self, endpoint: int, data: bytes, timeout: int | None = None) -> int:
        _ = (endpoint, timeout)
        if self.write_errors:
            raise self.write_errors.popleft()
        op, length = decode_packet_header(data[:HEADER_SIZE])
        payload = bytes(data[HEADER_SIZE : HEADER_SIZE + length])
        reply = self._handle_command(op, payload)
        if reply is not None:
            self.pending_reads.append(reply)
        return len(data)

    def read(self, endpoint: int, size_or_buffer: int, timeout: int | None = None) -> bytes:
        _ = (endpoint, timeout)
        if self.read_errors:
            raise self.read_errors.popleft()
        if self.infinite_garbage_until_reset:
            return b"\xde\xad\xbe\xef" * (size_or_buffer // 4)
        if not self.pending_reads:
            raise TimeoutError("mock USB bulk IN timed out")
        chunk = self.pending_reads.popleft()
        if len(chunk) > size_or_buffer:
            self.pending_reads.appendleft(chunk[size_or_buffer:])
            return chunk[:size_or_buffer]
        return chunk


def _patch_usb_lifecycle(
    monkeypatch: pytest.MonkeyPatch,
    *,
    find_fn: Any,
    claim_fn: Any | None = None,
) -> tuple[list[tuple[Any, int]], list[Any]]:
    released: list[tuple[Any, int]] = []
    disposed: list[Any] = []
    monkeypatch.setattr("nulz_sm2.transport.find_sm2_usb_devices", find_fn)
    monkeypatch.setattr(
        "nulz_sm2.transport._claim_usb_device",
        claim_fn if claim_fn is not None else (lambda _d: (0, DEFAULT_EP_OUT, DEFAULT_EP_IN, 64)),
    )
    monkeypatch.setattr(
        "usb.util.release_interface",
        lambda dev, intf: released.append((dev, intf)),
    )
    monkeypatch.setattr("usb.util.dispose_resources", disposed.append)
    return released, disposed


class TestOpenSyncEndpointFlush:
    def test_recovers_from_stale_bulk_in_reply_without_usb_reset(self):
        dev = _RecoverableUsbDevice()
        # Simulate a stale partial 0x1C reply left in Bulk IN from an aborted process.
        dev.pending_reads.append(b"\xff\xee\xdd\xcc" * 40)
        dev.pending_reads.append(encode_packet(SmStatus.SUCCESS, b"OLD!"))

        tr = Sm2UsbTransport(dev, clock=lambda: 100.0, sleep=lambda _s: None)
        assert tr.sync_on_open(retries=3, retry_delay_s=0.0)
        assert dev.clear_halt_calls == [DEFAULT_EP_OUT, DEFAULT_EP_IN]
        assert dev.reset_calls == 0
        assert len(dev.echo_tokens) == 2
        assert dev.echo_tokens[0] != dev.echo_tokens[1]

    def test_recovers_from_stale_packet_with_disconnect_status_byte_and_clears_stale_async(self):
        dev = _RecoverableUsbDevice()
        # Pre-open 0xFE event followed by a stale packet whose status byte is 0x09.
        stale_frame = encode_can_frame_record(Sm2CanFrame(0x123, b"\x01\x02"), include_bus_idx=True)
        dev.pending_reads.append(
            encode_packet(
                Opcode.ASYNC_EVENT,
                struct.pack("<BBH", AsyncEventType.CAN_RX, 0, len(stale_frame)) + stale_frame,
            )
        )
        dev.pending_reads.append(encode_packet(SmStatus.DEVICE_NOT_FOUND, b""))

        tr = Sm2UsbTransport(dev, clock=lambda: 50.0, sleep=lambda _s: None)
        assert tr.sync_on_open(retries=3, retry_delay_s=0.0)
        assert dev.reset_calls == 0
        assert tr.drain_can_rx(0) == []
        assert tr.last_fifo_status is None

    def test_clears_pre_open_async_events_when_first_ping_succeeds(self):
        dev = _RecoverableUsbDevice()
        stale_frame = encode_can_frame_record(Sm2CanFrame(0x321, b"\xaa\xbb"), include_bus_idx=True)
        dev.pending_reads.append(
            encode_packet(
                Opcode.ASYNC_EVENT,
                struct.pack("<BBH", AsyncEventType.CAN_RX, 0, len(stale_frame)) + stale_frame,
            )
        )
        tr = Sm2UsbTransport(dev, clock=lambda: 50.0, sleep=lambda _s: None)
        assert tr.sync_on_open(retries=3, retry_delay_s=0.0)
        assert dev.ping_attempts == 1
        assert tr.drain_can_rx(0) == []


class TestOpenSyncDeviceReset:
    def test_open_escalates_to_in_place_usb_reset_and_reclaims_interface(self, monkeypatch):
        dev = _RecoverableUsbDevice(wedged_until_reset=True)
        claim_calls: list[Any] = []

        def _claim(d: Any) -> tuple[int, int, int, int]:
            claim_calls.append(d)
            return (0, DEFAULT_EP_OUT, DEFAULT_EP_IN, 64)

        released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [dev],
            claim_fn=_claim,
        )
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        tr = Sm2UsbTransport.open(ping_retries=3)
        try:
            assert dev.ping_attempts == 3
            assert dev.clear_halt_calls == [DEFAULT_EP_OUT, DEFAULT_EP_IN]
            assert dev.reset_calls == 1
            assert claim_calls == [dev, dev]
            assert released == [(dev, 0)]
            assert disposed == []
            assert tr.ping(b"SYNC")
        finally:
            tr.close()

        assert released == [(dev, 0), (dev, 0)]
        assert disposed == [dev]

    def test_open_recovers_after_reset_reenumeration_matching_physical_port(self, monkeypatch):
        old_dev = _RecoverableUsbDevice(
            serial_number=111111,
            bus=1,
            address=5,
            port_numbers=(1, 2),
            wedged_until_reset=True,
        )
        old_dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        other_dev = _RecoverableUsbDevice(
            serial_number=222222,
            bus=1,
            address=7,
            port_numbers=(1, 3),
        )
        reenum_dev = _RecoverableUsbDevice(
            serial_number=111111,
            bus=1,
            address=8,
            port_numbers=(1, 2),
        )

        # Initial open sees [old_dev, other_dev]; first rediscovery poll sees only other_dev;
        # second rediscovery poll sees [reenum_dev, other_dev].
        scans = deque(
            [
                [old_dev, other_dev],
                [other_dev],
                [reenum_dev, other_dev],
            ]
        )
        claimed: list[Any] = []

        def _find(**_kw: Any) -> list[Any]:
            return scans.popleft() if scans else [reenum_dev, other_dev]

        def _claim(d: Any) -> tuple[int, int, int, int]:
            claimed.append(d)
            return (0, DEFAULT_EP_OUT, DEFAULT_EP_IN, 64)

        released, disposed = _patch_usb_lifecycle(monkeypatch, find_fn=_find, claim_fn=_claim)
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        dev = Sm2Device.open(bus=1, address=5)
        try:
            assert isinstance(dev.transport, Sm2UsbTransport)
            assert dev.transport._dev is reenum_dev
            assert dev.device_info is not None
            assert dev.device_info.serial_number == 111111
            assert old_dev.reset_calls == 1
            assert other_dev.reset_calls == 0
            assert claimed == [old_dev, reenum_dev]
            assert disposed == [old_dev]
        finally:
            dev.close()

        assert released == [(old_dev, 0), (reenum_dev, 0)]
        assert disposed == [old_dev, reenum_dev]

    def test_open_recovers_after_stale_handle_reclaim_on_single_adapter_without_port_numbers(
        self, monkeypatch
    ):
        old_dev = _RecoverableUsbDevice(
            bus=2,
            address=4,
            port_numbers=None,
            wedged_until_reset=True,
        )
        new_dev = _RecoverableUsbDevice(
            bus=2,
            address=9,
            port_numbers=None,
        )
        scans = deque([[old_dev], [new_dev]])
        old_claims = 0

        def _claim(d: Any) -> tuple[int, int, int, int]:
            nonlocal old_claims
            if d is old_dev:
                old_claims += 1
                if old_claims == 2:
                    raise Sm2DisconnectedError("stale handle after reset")
            return (0, DEFAULT_EP_OUT, DEFAULT_EP_IN, 64)

        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: scans.popleft() if scans else [new_dev],
            claim_fn=_claim,
        )
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        tr = Sm2UsbTransport.open(index=0, ping_retries=3)
        try:
            assert tr._dev is new_dev
            assert old_dev.reset_calls == 1
            assert disposed == [old_dev]
        finally:
            tr.close()
        assert disposed == [old_dev, new_dev]

    def test_open_fails_closed_when_multi_adapter_reenum_without_port_numbers_is_ambiguous(
        self, monkeypatch
    ):
        old_dev = _RecoverableUsbDevice(
            bus=1,
            address=5,
            port_numbers=None,
            wedged_until_reset=True,
        )
        old_dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        other_dev = _RecoverableUsbDevice(
            bus=1,
            address=7,
            port_numbers=None,
        )
        scans = deque([[old_dev, other_dev]])
        claimed: list[Any] = []

        def _claim(d: Any) -> tuple[int, int, int, int]:
            claimed.append(d)
            return (0, DEFAULT_EP_OUT, DEFAULT_EP_IN, 64)

        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: scans.popleft() if scans else [other_dev],
            claim_fn=_claim,
        )
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        with pytest.raises(Sm2DisconnectedError, match="0x86 sync ping"):
            Sm2UsbTransport.open(bus=1, address=5, ping_retries=3)

        assert claimed == [old_dev]
        assert other_dev.ping_attempts == 0
        assert disposed == [old_dev]

    def test_open_falls_back_to_endpoint_flush_when_reset_is_unsupported(self, monkeypatch):
        dev = _RecoverableUsbDevice()
        dev.fail_echo_attempts = 2
        dev.reset_error = _FakeUsbError("Operation not supported", error_code=-12)
        claimed: list[Any] = []

        def _claim(d: Any) -> tuple[int, int, int, int]:
            claimed.append(d)
            return (0, DEFAULT_EP_OUT, DEFAULT_EP_IN, 64)

        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [dev],
            claim_fn=_claim,
        )
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        tr = Sm2UsbTransport.open(ping_retries=3)
        try:
            assert dev.reset_calls == 1
            assert claimed == [dev, dev]
            # Halt clear after attempt 0 plus fallback after unsupported reset on attempt 1.
            assert len(dev.clear_halt_calls) == 4
            assert dev.ping_attempts == 3
            assert disposed == []
        finally:
            tr.close()
        assert disposed == [dev]

    def test_open_by_serial_recovers_wedged_target_adapter_via_reset(self, monkeypatch):
        dev_a = _RecoverableUsbDevice(serial_number=111111, bus=1, address=4, port_numbers=(1, 1))
        dev_b = _RecoverableUsbDevice(
            serial_number=222222,
            bus=1,
            address=5,
            port_numbers=(1, 2),
            wedged_until_reset=True,
        )
        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [dev_a, dev_b],
        )
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        tr = Sm2UsbTransport.open(serial="222222", ping_retries=3)
        try:
            assert tr._dev is dev_b
            assert dev_a.reset_calls == 0
            assert dev_b.reset_calls == 1
            # Pass 1 probes dev_a (wrong serial) and dev_b (no reset); pass 2 resets dev_b.
            assert disposed == [dev_a, dev_b]
        finally:
            tr.close()
        assert disposed == [dev_a, dev_b, dev_b]

    def test_open_by_serial_probes_healthy_target_before_resetting_wedged_sibling(
        self, monkeypatch
    ):
        wedged_other = _RecoverableUsbDevice(
            serial_number=111111,
            bus=1,
            address=4,
            port_numbers=(1, 1),
            wedged_until_reset=True,
        )
        healthy_target = _RecoverableUsbDevice(
            serial_number=222222,
            bus=1,
            address=5,
            port_numbers=(1, 2),
        )
        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [wedged_other, healthy_target],
        )
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        tr = Sm2UsbTransport.open(serial="222222", ping_retries=3)
        try:
            assert tr._dev is healthy_target
            assert wedged_other.reset_calls == 0
            assert healthy_target.reset_calls == 0
            assert disposed == [wedged_other]
        finally:
            tr.close()
        assert disposed == [wedged_other, healthy_target]

    def test_reenum_with_duplicate_usb_serial_prefers_physical_port_without_probing_neighbor(
        self, monkeypatch
    ):
        old_dev = _RecoverableUsbDevice(
            bus=1,
            address=5,
            port_numbers=(1, 2),
            i_serial_number=3,
            wedged_until_reset=True,
        )
        old_dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        other_dev = _RecoverableUsbDevice(
            bus=1,
            address=7,
            port_numbers=(1, 3),
            i_serial_number=3,
        )
        reenum_dev = _RecoverableUsbDevice(
            bus=1,
            address=8,
            port_numbers=(1, 2),
            i_serial_number=3,
        )
        scans = deque([[old_dev, other_dev], [other_dev], [other_dev, reenum_dev]])
        probed_serial_devs: list[Any] = []
        claimed: list[Any] = []

        def _get_string(dev: Any, _idx: int) -> str:
            probed_serial_devs.append(dev)
            return "SM2-DUP"

        def _claim(d: Any) -> tuple[int, int, int, int]:
            claimed.append(d)
            return (0, DEFAULT_EP_OUT, DEFAULT_EP_IN, 64)

        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: scans.popleft() if scans else [other_dev, reenum_dev],
            claim_fn=_claim,
        )
        monkeypatch.setattr("usb.util.get_string", _get_string)
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        tr = Sm2UsbTransport.open(bus=1, address=5, ping_retries=3)
        try:
            assert tr._dev is reenum_dev
            assert other_dev not in probed_serial_devs
            assert claimed == [old_dev, reenum_dev]
            assert disposed == [old_dev]
        finally:
            tr.close()
        assert disposed == [old_dev, reenum_dev]

    def test_reenum_with_duplicate_usb_serial_without_port_numbers_fails_closed(self, monkeypatch):
        old_dev = _RecoverableUsbDevice(
            bus=1,
            address=5,
            port_numbers=None,
            i_serial_number=3,
            wedged_until_reset=True,
        )
        old_dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        other_dev = _RecoverableUsbDevice(
            bus=1,
            address=7,
            port_numbers=None,
            i_serial_number=3,
        )
        scans = deque([[old_dev, other_dev]])
        claimed: list[Any] = []

        def _claim(d: Any) -> tuple[int, int, int, int]:
            claimed.append(d)
            return (0, DEFAULT_EP_OUT, DEFAULT_EP_IN, 64)

        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: scans.popleft() if scans else [other_dev],
            claim_fn=_claim,
        )
        monkeypatch.setattr("usb.util.get_string", lambda _dev, _idx: "SM2-DUP")
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        with pytest.raises(Sm2DisconnectedError, match="0x86 sync ping"):
            Sm2UsbTransport.open(bus=1, address=5, ping_retries=3)

        assert claimed == [old_dev]
        assert other_dev.ping_attempts == 0
        # Pre-reset uniqueness probe disposes other_dev; reset failure disposes old_dev.
        assert disposed == [other_dev, old_dev]

    def test_rediscover_tolerates_transient_usb_error_during_bus_scan(self, monkeypatch):
        old_dev = _RecoverableUsbDevice(
            bus=1,
            address=5,
            port_numbers=(1, 2),
            wedged_until_reset=True,
        )
        old_dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        reenum_dev = _RecoverableUsbDevice(
            bus=1,
            address=6,
            port_numbers=(1, 2),
        )
        scan_step = 0

        def _find(**_kw: Any) -> list[Any]:
            nonlocal scan_step
            scan_step += 1
            if scan_step == 1:
                return [old_dev]
            if scan_step == 2:
                raise _FakeUsbError("I/O error scanning bus", error_code=-1, errno=5)
            return [reenum_dev]

        _released, disposed = _patch_usb_lifecycle(monkeypatch, find_fn=_find)
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        tr = Sm2UsbTransport.open(bus=1, address=5, ping_retries=3)
        try:
            assert tr._dev is reenum_dev
            assert scan_step == 3
            assert disposed == [old_dev]
        finally:
            tr.close()
        assert disposed == [old_dev, reenum_dev]


class TestOpenSyncBoundedFailures:
    def test_unpowered_adapter_fails_bounded_with_single_reset_and_clean_release(self, monkeypatch):
        dev = _RecoverableUsbDevice(unpowered=True)
        released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [dev],
        )
        sleeps: list[float] = []
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", sleeps.append)

        with pytest.raises(Sm2DisconnectedError, match="0x86 sync ping"):
            Sm2UsbTransport.open(ping_retries=5)

        assert dev.ping_attempts == 5
        assert dev.reset_calls == 1
        assert len(sleeps) == 4
        assert released == [(dev, 0), (dev, 0)]
        assert disposed == [dev]

    def test_continuous_stale_in_flood_is_bounded_and_recovered_by_reset(self, monkeypatch):
        dev = _RecoverableUsbDevice()
        dev.infinite_garbage_until_reset = True
        now = [0.0]

        def _clock() -> float:
            now[0] += 0.05
            return now[0]

        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [dev],
        )
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        tr = Sm2UsbTransport.open(ping_retries=3, clock=_clock)
        try:
            assert dev.reset_calls == 1
            assert dev.ping_attempts == 3
            assert disposed == []
        finally:
            tr.close()
        assert disposed == [dev]

    def test_physical_enodev_during_ping_aborts_immediately_without_reset_or_sleep(
        self, monkeypatch
    ):
        dev = _RecoverableUsbDevice()
        dev.write_errors.append(_FakeUsbError("No such device", error_code=-4, errno=19))
        released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [dev],
        )
        sleeps: list[float] = []
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", sleeps.append)

        with pytest.raises(Sm2DisconnectedError, match="0x86 sync ping"):
            Sm2UsbTransport.open(ping_retries=3)

        assert dev.reset_calls == 0
        assert dev.clear_halt_calls == []
        assert sleeps == []
        assert released == [(dev, 0)]
        assert disposed == [dev]

    def test_failed_reset_and_missing_reenum_are_bounded_and_dispose_once(self, monkeypatch):
        dev = _RecoverableUsbDevice(wedged_until_reset=True)
        dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        scans = 0

        def _find(**_kw: Any) -> list[Any]:
            nonlocal scans
            scans += 1
            return [dev] if scans == 1 else []

        released, disposed = _patch_usb_lifecycle(monkeypatch, find_fn=_find)
        sleeps: list[float] = []
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", sleeps.append)

        with pytest.raises(Sm2DisconnectedError, match="0x86 sync ping"):
            Sm2UsbTransport.open(ping_retries=3)

        assert dev.reset_calls == 1
        assert scans == 6  # 1 initial open + 5 bounded rediscovery polls
        assert len(sleeps) == 5  # 1 pre-attempt-1 sleep + 4 rediscovery poll sleeps
        assert released == [(dev, 0)]
        assert disposed == [dev]

    def test_non_reenum_reset_error_disposes_and_closes_owned_transport(self, monkeypatch):
        dev = _RecoverableUsbDevice(wedged_until_reset=True)
        dev.reset_error = _FakeUsbError("Access denied", error_code=-3, errno=13)
        released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [dev],
        )
        tr = Sm2UsbTransport(
            dev,
            interface_number=0,
            owns_device=True,
            sleep=lambda _s: None,
        )
        assert tr.sync_on_open(retries=3, retry_delay_s=0.0) is False
        assert dev.reset_calls == 1
        assert released == [(dev, 0)]
        assert disposed == [dev]
        with pytest.raises(Sm2DisconnectedError, match="closed"):
            tr.transact(Opcode.READ_VOLTAGES)
        tr.close()
        assert disposed == [dev]

    def test_unowned_device_reset_success_unsupported_and_error(self):
        # 1. Unowned device recovers via reset().
        dev1 = _RecoverableUsbDevice(wedged_until_reset=True)
        tr1 = Sm2UsbTransport(dev1, sleep=lambda _s: None)
        assert tr1.sync_on_open(retries=3, retry_delay_s=0.0) is True
        assert dev1.reset_calls == 1

        # 2. Unowned device whose reset() raises NotImplementedError falls back to flush.
        dev2 = _RecoverableUsbDevice()
        dev2.fail_echo_attempts = 2
        dev2.reset_error = NotImplementedError("reset unsupported")
        tr2 = Sm2UsbTransport(dev2, sleep=lambda _s: None)
        assert tr2.sync_on_open(retries=3, retry_delay_s=0.0) is True
        assert dev2.reset_calls == 1
        assert len(dev2.clear_halt_calls) == 4

        # 3. Unowned device whose reset() raises OSError stops cleanly.
        dev3 = _RecoverableUsbDevice(wedged_until_reset=True)
        dev3.reset_error = OSError("I/O error during reset")
        tr3 = Sm2UsbTransport(dev3, sleep=lambda _s: None)
        assert tr3.sync_on_open(retries=3, retry_delay_s=0.0) is False
        assert dev3.reset_calls == 1

    def test_can_bus_open_recovers_wedged_adapter_and_reenum_matches_usb_serial(self, monkeypatch):
        old_dev = _RecoverableUsbDevice(
            bus=1,
            address=5,
            port_numbers=None,
            i_serial_number=3,
            wedged_until_reset=True,
        )
        old_dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        reenum_dev = _RecoverableUsbDevice(
            bus=2,
            address=9,
            port_numbers=None,
            i_serial_number=3,
        )
        other_dev = _RecoverableUsbDevice(
            bus=2,
            address=10,
            port_numbers=None,
            i_serial_number=3,
        )
        serials = {id(old_dev): "SM2-USB-A", id(reenum_dev): "SM2-USB-A", id(other_dev): "SM2-B"}
        scans = deque([[old_dev, other_dev], [other_dev, reenum_dev]])
        _released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: scans.popleft() if scans else [other_dev, reenum_dev],
        )
        monkeypatch.setattr("usb.util.get_string", lambda dev, _idx: serials[id(dev)])
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        bus = Sm2CanBus(channel="SM2-USB-A", bitrate=500_000, pins=(6, 14))
        try:
            assert isinstance(bus.device.transport, Sm2UsbTransport)
            assert bus.device.transport._dev is reenum_dev
            assert old_dev.reset_calls == 1
            # Pre-reset uniqueness check and rejected rediscovery probe both dispose other_dev.
            assert disposed == [other_dev, old_dev, other_dev]
        finally:
            bus.shutdown()
        assert disposed == [other_dev, old_dev, other_dev, reenum_dev]

    def test_keyboard_interrupt_during_reset_still_disposes_resources(self, monkeypatch):
        dev = _RecoverableUsbDevice(wedged_until_reset=True)
        dev.reset_error = None

        def _interrupt_reset() -> None:
            dev.reset_calls += 1
            raise KeyboardInterrupt

        dev.reset = _interrupt_reset  # type: ignore[method-assign]
        released, disposed = _patch_usb_lifecycle(
            monkeypatch,
            find_fn=lambda **_kw: [dev],
        )
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        with pytest.raises(KeyboardInterrupt):
            Sm2UsbTransport.open(ping_retries=3)
        assert dev.reset_calls == 1
        assert released == [(dev, 0)]
        assert disposed == [dev]

    def test_keyboard_interrupt_during_rediscover_avoids_double_dispose_and_closes(
        self, monkeypatch
    ):
        dev = _RecoverableUsbDevice(wedged_until_reset=True)
        dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        calls = 0

        def _find(**_kw: Any) -> list[Any]:
            nonlocal calls
            calls += 1
            if calls == 1:
                return [dev]
            raise KeyboardInterrupt

        released, disposed = _patch_usb_lifecycle(monkeypatch, find_fn=_find)
        monkeypatch.setattr("nulz_sm2.transport.time.sleep", lambda _s: None)

        with pytest.raises(KeyboardInterrupt):
            Sm2UsbTransport.open(ping_retries=3)
        assert released == [(dev, 0)]
        assert disposed == [dev]

        # Direct sync_on_open() caller must also observe a closed transport after interrupt.
        dev2 = _RecoverableUsbDevice(wedged_until_reset=True)
        dev2.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        released.clear()
        disposed.clear()

        def _interrupt_rediscover(_identity: Any) -> Any:
            raise KeyboardInterrupt

        tr = Sm2UsbTransport(
            dev2,
            interface_number=0,
            owns_device=True,
            rediscovery=UsbRediscovery(
                prepare_identity=capture_usb_device_identity,
                rediscover=_interrupt_rediscover,
            ),
            sleep=lambda _s: None,
        )
        with pytest.raises(KeyboardInterrupt):
            tr.sync_on_open(retries=3, retry_delay_s=0.0)
        assert released == [(dev2, 0)]
        assert disposed == [dev2]
        with pytest.raises(Sm2DisconnectedError, match="closed"):
            tr.transact(Opcode.READ_VOLTAGES)
        tr.close()
        assert disposed == [dev2]

    def test_concurrent_close_cancels_rediscovery_polling_immediately(self, monkeypatch):
        dev = _RecoverableUsbDevice(wedged_until_reset=True)
        dev.reset_error = _FakeUsbError("Entity not found", error_code=-5, errno=2)
        in_poll = threading.Event()
        poll_count = 0

        def _rediscover(_identity: Any) -> Any:
            nonlocal poll_count
            poll_count += 1
            in_poll.set()
            return None

        _patch_usb_lifecycle(monkeypatch, find_fn=lambda **_kw: [dev])
        monkeypatch.setattr("nulz_sm2.transport.RESET_REENUM_POLL_S", 2.0)

        tr = Sm2UsbTransport(
            dev,
            interface_number=0,
            owns_device=True,
            rediscovery=UsbRediscovery(
                prepare_identity=capture_usb_device_identity,
                rediscover=_rediscover,
            ),
        )
        # Skip the pre-reset retry delay so the test reaches rediscovery polling immediately,
        # while rediscovery itself waits on the real _closing.wait() up to the 1.0s budget.
        first_sleep = [True]
        orig_wait = tr._wait_or_sleep

        def _fast_first_sleep(delay_s: float) -> None:
            if first_sleep[0]:
                first_sleep[0] = False
                return
            orig_wait(delay_s)

        tr._wait_or_sleep = _fast_first_sleep  # type: ignore[method-assign]

        result_holder: list[bool] = []
        sync_thread = threading.Thread(
            target=lambda: result_holder.append(tr.sync_on_open(retries=3, retry_delay_s=2.0))
        )

        start = time.monotonic()
        sync_thread.start()
        assert in_poll.wait(timeout=2.0)
        tr.close()
        sync_thread.join(timeout=2.0)
        elapsed = time.monotonic() - start

        assert not sync_thread.is_alive()
        assert result_holder == [False]
        assert poll_count == 1
        assert elapsed < 0.5

    def test_transact_serializes_behind_in_progress_sync_on_open(self):
        dev = _RecoverableUsbDevice()
        dev.fail_echo_attempts = 1
        entered_sleep = threading.Event()
        release_sleep = threading.Event()
        op_order: list[int] = []
        orig_write = dev.write

        def _recording_write(endpoint: int, data: bytes, timeout: int | None = None) -> int:
            op, _length = decode_packet_header(data[:HEADER_SIZE])
            op_order.append(op)
            return orig_write(endpoint, data, timeout=timeout)

        dev.write = _recording_write  # type: ignore[method-assign]

        def _gated_sleep(_dt: float) -> None:
            entered_sleep.set()
            assert release_sleep.wait(timeout=2.0)

        tr = Sm2UsbTransport(dev, sleep=_gated_sleep)
        sync_result: list[bool] = []
        transact_result: list[bytes] = []

        t_sync = threading.Thread(
            target=lambda: sync_result.append(tr.sync_on_open(retries=3, retry_delay_s=0.05))
        )
        t_tx = threading.Thread(
            target=lambda: transact_result.append(tr.transact(Opcode.READ_VOLTAGES, timeout_s=1.0))
        )
        t_sync.start()
        assert entered_sleep.wait(timeout=2.0)
        t_tx.start()
        time.sleep(0.03)
        # READ_VOLTAGES must wait until sync_on_open finishes all phases under self._lock.
        assert op_order == [Opcode.ECHO]
        release_sleep.set()
        t_sync.join(timeout=2.0)
        t_tx.join(timeout=2.0)

        assert sync_result == [True]
        assert len(transact_result) == 1
        assert op_order == [Opcode.ECHO, Opcode.ECHO, Opcode.READ_VOLTAGES]
