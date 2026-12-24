"""Mock the Windows driver and verify the shared USB fallback policy."""

import subprocess
import sys
from threading import Event, Thread
from types import SimpleNamespace

import pytest
import usb.core

from nulz_sm2 import transport
from nulz_sm2.errors import Sm2DisconnectedError, Sm2ProtocolError, Sm2TimeoutError, SmStatus
from nulz_sm2.protocol import Opcode, encode_packet
from nulz_sm2.win_ndis import SmNdisUsbDevice, select_sm2_device_name


class FakePipe:
    def __init__(self):
        self.names = ["SmUsb000"]
        self.calls = []
        self.closed = []
        self.closed_event = Event()
        self.response = b"test"
        self.error = None

    def device_names(self):
        return self.names

    def open(self, name):
        self.calls.append(("open", name))
        return 42

    def ioctl(self, handle, code, buffer, timeout_ms):
        self.calls.append((handle, code, bytes(buffer), timeout_ms))
        if self.error:
            raise self.error
        if code == 0x22200A:
            buffer[: len(self.response)] = self.response
            return len(self.response)
        return 0

    def close(self, handle):
        self.closed.append(handle)
        self.closed_event.set()


def test_device_link_selection_is_unambiguous():
    assert select_sm2_device_name(["SmUsb000", "C:"]) == "SmUsb000"
    assert select_sm2_device_name(["SmUsb000", "SmUsb_PID_0001_000"]) == "SmUsb_PID_0001_000"
    for names in [[], ["SmUsb000", "SmUsb001"], ["SmUsb_PID_0002_000"]]:
        with pytest.raises(Sm2DisconnectedError):
            select_sm2_device_name(names)


def test_native_pipe_uses_vendor_ioctls_and_closes_once():
    api = FakePipe()
    device = SmNdisUsbDevice.open(api=api)
    assert device.write(0x02, b"ping", timeout=125) == 4
    assert device.read(0x81, 64, timeout=300) == b"test"
    assert api.calls == [
        ("open", "SmUsb000"),
        (42, 0x222005, b"ping", 125),
        (42, 0x22200A, bytes(64), 300),
    ]
    with pytest.raises(Sm2ProtocolError):
        device.write(0x81, b"bad")
    device.close()
    device.close()
    assert api.closed == [42]
    with pytest.raises(Sm2DisconnectedError):
        device.read(0x81, 64)


@pytest.mark.parametrize("error", [Sm2TimeoutError("cancelled mid-reply"), OSError("I/O failed")])
@pytest.mark.parametrize("endpoint", [0x81, 0x02])
def test_failed_bulk_transfer_invalidates_stream(error, endpoint):
    api = FakePipe()
    device = SmNdisUsbDevice.open(api=api)
    api.error = error
    if endpoint == 0x81:
        with pytest.raises(Sm2DisconnectedError, match="bulk transfer failed"):
            device.read(endpoint, 64, timeout=100)
    else:
        with pytest.raises(Sm2DisconnectedError, match="bulk transfer failed"):
            device.write(endpoint, b"command", timeout=100)
    api.error = None
    with pytest.raises(Sm2DisconnectedError, match="closed"):
        device.write(0x02, b"next")
    assert len(api.calls) == 2  # open and one bulk operation, never the next command
    device.close()
    assert api.closed_event.wait(2)
    assert api.closed == [42]


def reject_claim(_dev, *, backend_error_code):
    error = (
        NotImplementedError("unsupported driver")
        if backend_error_code is None
        else usb.core.USBError("unsupported driver", error_code=backend_error_code)
    )
    raise Sm2DisconnectedError("claim failed") from error


@pytest.mark.parametrize(
    ("platform", "error", "count", "falls_back"),
    [
        ("win32", -12, 1, True),
        ("win32", None, 1, True),
        ("linux", None, 1, False),
        ("win32", -12, 2, False),
        ("win32", -3, 1, False),
        ("linux", -12, 1, False),
        ("darwin", -12, 1, False),
    ],
)
def test_fallback_only_for_unsupported_windows_single_sm2(
    monkeypatch, platform, error, count, falls_back
):
    dev = SimpleNamespace(idVendor=0x20A2, idProduct=1, bus=1, address=2)
    api = FakePipe()
    monkeypatch.setattr(transport, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(transport, "find_sm2_usb_devices", lambda **_kw: [dev] * count)
    monkeypatch.setattr(
        transport, "_claim_usb_device", lambda d: reject_claim(d, backend_error_code=error)
    )
    pipe = SmNdisUsbDevice.open(api=api) if falls_back else None

    def open_pipe():
        assert pipe is not None
        return pipe

    monkeypatch.setattr(SmNdisUsbDevice, "open", open_pipe)
    if falls_back:
        result = transport.Sm2UsbTransport.open(bus=1, address=2, sync_ping=False)
        result.close()
        assert api.closed == [42]
    else:
        with pytest.raises(Sm2DisconnectedError):
            transport.Sm2UsbTransport.open(bus=1, address=2, sync_ping=False)
        assert not api.calls


def test_driver_deadline_discards_connection_and_defers_close():
    started, release, closed = Event(), Event(), Event()

    class BlockingPipe:
        def __init__(self):
            self.closed = []

        def device_names(self):
            return ["SmUsb000"]

        def open(self, name):
            return 42

        def ioctl(self, handle, code, buffer, timeout_ms):
            started.set()
            assert release.wait(5)
            return 0

        def close(self, handle):
            self.closed.append(handle)
            closed.set()

    api = BlockingPipe()
    device = SmNdisUsbDevice.open(api=api)
    try:
        with pytest.raises(Sm2DisconnectedError, match="deadline"):
            device.read(0x81, 64, timeout=50)
        assert started.is_set()
        assert not closed.is_set()
        with pytest.raises(Sm2DisconnectedError, match="closed"):
            device.write(0x02, b"ping")
        device.close()
        assert not closed.is_set()
    finally:
        release.set()
    assert closed.wait(5)
    assert api.closed == [42]


def test_empty_driver_read_invalidates_stream():
    api = FakePipe()
    api.response = b""
    device = SmNdisUsbDevice.open(api=api)
    with pytest.raises(Sm2DisconnectedError, match="invalid Bulk IN byte count"):
        device.read(0x81, 64)
    with pytest.raises(Sm2DisconnectedError, match="closed"):
        device.write(0x02, b"next")
    device.close()
    assert api.closed_event.wait(2)
    assert api.closed == [42]


def test_concurrent_close_waits_for_io_without_double_close(monkeypatch):
    entered, release, returned = Event(), Event(), Event()

    api = FakePipe()
    original_ioctl = api.ioctl

    def slow_ioctl(handle, code, buffer, timeout_ms):
        entered.set()
        assert release.wait(5)
        return original_ioctl(handle, code, buffer, timeout_ms)

    monkeypatch.setattr(api, "ioctl", slow_ioctl)
    device = SmNdisUsbDevice.open(api=api)

    def read():
        assert device.read(0x81, 64, timeout=4000) == b"test"
        returned.set()

    reader = Thread(target=read)
    closer = Thread(target=device.close)
    reader.start()
    try:
        assert entered.wait(2)
        closer.start()
        assert not api.closed_event.wait(0.05)
    finally:
        release.set()
        reader.join(5)
        closer.join(5)
    assert returned.is_set()
    assert api.closed == [42]
    device.close()
    assert api.closed == [42]


def test_driver_stall_does_not_block_interpreter_exit():
    code = """
from threading import Event
from nulz_sm2.errors import Sm2DisconnectedError
from nulz_sm2.win_ndis import SmNdisUsbDevice
class Pipe:
    def device_names(self): return ["SmUsb000"]
    def open(self, name): return 42
    def close(self, handle): pass
    def ioctl(self, *args): Event().wait(30)
device = SmNdisUsbDevice.open(api=Pipe())
try:
    device.read(0x81, 64, timeout=50)
except Sm2DisconnectedError:
    pass
else:
    raise AssertionError("deadline not enforced")
device.close()
"""
    subprocess.run([sys.executable, "-c", code], check=True, timeout=5)


def test_fallback_rejects_unknown_or_changed_usb_identity(monkeypatch):
    dev = SimpleNamespace(idVendor=0x20A2, idProduct=1, bus=None, address=None)
    monkeypatch.setattr(transport, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(transport, "find_sm2_usb_devices", lambda **_kw: [dev])
    monkeypatch.setattr(
        transport, "_claim_usb_device", lambda d: reject_claim(d, backend_error_code=-12)
    )
    monkeypatch.setattr(SmNdisUsbDevice, "open", lambda: pytest.fail("ambiguous USB open"))
    with pytest.raises(Sm2DisconnectedError, match="device changed"):
        transport.Sm2UsbTransport.open(sync_ping=False)


def test_native_exchange_deadline_between_successful_ioctls():
    api = FakePipe()
    device = SmNdisUsbDevice.open(api=api)
    ticks = iter([0.0, 0.0, 2.0])
    tr = transport.Sm2UsbTransport(
        device,
        close_device=device.close,
        discard_on_incomplete_exchange=True,
        clock=lambda: next(ticks),
    )
    with pytest.raises(Sm2DisconnectedError, match="exchange incomplete"):
        tr.transact(Opcode.ECHO, b"ping", timeout_s=1)
    assert api.closed == [42]
    assert len(api.calls) == 2  # The write succeeded; no safe reply boundary exists.
    with pytest.raises(Sm2DisconnectedError, match="closed"):
        device.write(0x02, b"next")


def test_complete_ecu_timeout_reply_keeps_native_session_alive():
    api = FakePipe()
    api.response = encode_packet(SmStatus.NO_RESPONSE, b"")
    device = SmNdisUsbDevice.open(api=api)
    tr = transport.Sm2UsbTransport(
        device, close_device=device.close, discard_on_incomplete_exchange=True
    )
    try:
        with pytest.raises(Sm2TimeoutError, match="NO_RESPONSE"):
            tr.transact(Opcode.ISOTP_EXCHANGE)
        api.response = encode_packet(SmStatus.SUCCESS, b"ping")
        assert tr.transact(Opcode.ECHO, b"ping") == b"ping"
    finally:
        tr.close()
    assert api.closed == [42]
