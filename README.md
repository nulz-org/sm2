# nulz-sm2

Native user-space Python driver and wire protocol specification for **Scanmatik 2 / 2 Pro (SM2 Pro)** USB adapters (`VID 0x20A2`, `PID 0x0001`). Uses `pyusb` / `libusb` on macOS, Linux and Windows, with native Windows support for the installed Scanmatik USB-NDIS driver.

Protocol specification: [`PROTOCOL.md`](PROTOCOL.md).

## Capabilities

- **User-space USB transport (`nulz_sm2.transport`):** direct `libusb` Bulk OUT/IN transport (`VID 0x20A2`, `PID 0x0001`), automatic bulk endpoint and `wMaxPacketSize` discovery, `0x86` echo sync with open-time endpoint halt clearing, stale Bulk IN flush, and bounded USB device reset on sync failure (with fail-closed re-lookup by physical port/serial), runtime pipe recovery (`clear_halt` + stale IN flush + echo retry on transient `EIO`/`EPIPE`/`EINTR` errors and timeouts, escalating to `Sm2DisconnectedError`), single-transfer `0x1C` Bulk IN reads with reusable buffers, and `0xFD`/`0xFC`/`0xFE` async event handling. Note: SM2 Pro requires external 12V power on OBD pin 16 to boot its application firmware.
- **Raw CAN / CAN-FD, streaming shuttle, and `python-can` plugin (`nulz_sm2.stream`, `nulz_sm2.can_bus`):** streaming CAN and CAN-FD via `0x1C` (`CAN_SHUTTLE_J2534`), dedicated background full-duplex `Sm2CanStream` worker (`Sm2Device.open_can_stream()`) coalescing TX and RX shuttles with monotonic sub-batch host timestamping (`CanBatchTimestampPacer`), hardware acceptance filters (`PASS`/`BLOCK`), pin multiplexer routing (`6/14`, `3/11`, `13/12`, `12/13`, SW-CAN pin `1`), optional internal 120-ohm termination on pins `6/14`, and registered `python-can` interface entry point (`interface="sm2"`).
- **Hardware ISO-TP (`nulz_sm2.device`, `nulz_sm2.channels`):**
  - **MCU Flow-Control offload (`j2534_hw_fc`):** installs a 59-byte `filter_type=2` Flow Control rule in `0x50`–`0x52` so the SM2 Pro MCU handles real-time `30 BS STmin` turnarounds and CF pacing while the host handles SF/FF/CF PDU framing and `NRC 0x78` `ResponsePending`.
  - **Synchronous on-chip ISO-TP (`sync_0b`):** single-call PDU exchange (up to 4095 bytes) via opcode `0x0B`.
- **K-Line / SUART (`ISO9141`, `ISO14230`):** `5BAUD_INIT` (`0x04`), `FAST_INIT` (`0x10`/`0x08`), configurable `P1_MAX`/`P3_MIN`/`P4_MIN`, K+L or K-Line-only pin multiplexing across OBD pins `1..15`, optional `6/14` CAN-transceiver remap, and `0x1D` streaming word shuttle.
- **Battery and programming voltage:** `READ_VBATT` / `READ_PROG_VOLTAGE` (`0x20`) and `PassThruSetProgrammingVoltage` (`5..24V`, `SHORT_TO_GROUND`, `VOLTAGE_OFF` via `0x50` pin masks).

## Installation

```sh
# macOS prerequisite
brew install libusb

# Install wheel (with optional bundled libusb-1.0 or python-can support)
pip install nulz-sm2
pip install "nulz-sm2[libusb]"
pip install "nulz-sm2[can]"
```

### Windows USB driver binding

Windows may bind the adapter to the official Scanmatik USB-NDIS driver
(SmNdis) rather than WinUSB. libusb can enumerate such a device but rejects
opening it with LIBUSB_ERROR_NOT_SUPPORTED (-12). USB enumeration still
requires `libusb-1.0.dll` on Windows (install `nulz-sm2[libusb]` unless your
environment already bundles `libusb-1.0.dll`). For a single connected
SM2 / SM2 Pro, the driver falls back to its native SmNdis bulk device link
without replacing the installed kernel driver or requiring J2534. WinUSB,
macOS and Linux continue using the existing libusb path. Close other
Scanmatik applications before opening the adapter. If multiple devices are
connected, disconnect other devices; the fallback does not guess the mapping
between driver links and USB bus addresses. The vendor driver can exceed a
caller-specified USB timeout. If a pending request misses that deadline, the
connection is discarded immediately and the driver handle is closed after
the outstanding operation drains. A failed or cancelled bulk transfer also
invalidates the stream, as does an incomplete request/reply exchange. An old
reply must never be mistaken for a new one. A complete adapter status reply
(such as ECU response timeout) does not invalidate the connection.
Reconnect rather than reusing a failed transport transaction.

## Quick examples

```python
from nulz_sm2 import Sm2Device, Sm2CanBus, VOLTAGE_OFF

with Sm2Device.open() as sm2:
    info = sm2.get_device_info()
    print(f"SM2 serial={info.serial_number} hw={info.hw_type.name} VBATT={sm2.read_vbatt():.2f}V")

    # Hardware ISO-TP on OBD pins 6/14 (or 3/11 via bus_idx=1, pins=(3, 11))
    isotp = sm2.open_isotp(tx_id=0x7E0, rx_id=0x7E8, bitrate=500_000, pins=(6, 14))
    resp = isotp.request(b"\x21\x10")

    # Programming voltage: 16.0V on AUX pin 0, then off
    sm2.set_programming_voltage(pin=0, voltage_mv=16000)
    sm2.set_programming_voltage(pin=0, voltage_mv=VOLTAGE_OFF)

# python-can plugin interface (when python-can is installed)
import can

bus = can.Bus(interface="sm2", channel=0, bitrate=500_000, pins=(6, 14), termination_120_ohm=True)
```

## CLI smoke-test utility

```sh
nulz-sm2 list
nulz-sm2 info
nulz-sm2 vbatt
nulz-sm2 can-dump --bitrate 500000 --pins 6,14 --listen-only --duration 5
```

## Donate

`nulz-sm2` is developed and maintained independently. If it helps your project, you can support ongoing development at [nulz.org/donate](https://nulz.org/donate/?from=sm2).

## License

MIT License -- see [`LICENSE`](LICENSE).
