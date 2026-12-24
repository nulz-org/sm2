"""Mock the Windows driver and verify the shared USB fallback policy."""

from threading import Event
from types import SimpleNamespace

import pytest
import usb.core

from nulz_sm2 import transport
from nulz_sm2.errors import Sm2DisconnectedError, Sm2ProtocolError, Sm2TimeoutError
from nulz_sm2.win_ndis import SmNdisUsbDevice, select_sm2_device_name


class FakePipe:
    def __init__(self):
        self.names = ["SmUsb000"]
        self.calls = []
        self.closed = []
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


def test_native_pipe_timeout_does_not_reopen():
    api = FakePipe()
    device = SmNdisUsbDevice.open(api=api)
    api.error = Sm2TimeoutError("timed out")
    with pytest.raises(Sm2TimeoutError):
        device.read(0x81, 64, timeout=20)
    device.close()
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


def test_empty_driver_read_is_timeout():
    api = FakePipe()
    api.response = b""
    device = SmNdisUsbDevice.open(api=api)
    try:
        with pytest.raises(Sm2TimeoutError, match="no data"):
            device.read(0x81, 64)
    finally:
        device.close()
