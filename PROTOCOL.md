# Scanmatik 2 / 2 Pro (SM2 Pro) Wire Protocol Specification

Technical wire-level protocol specification for the Scanmatik 2 (`hw_type=1`) and Scanmatik 2 Pro (`hw_type=2` / `3`) J2534 diagnostic adapters over USB (`VID 0x20A2`, `PID 0x0001`).

## 1. USB Transport Layer

| Property | Value |
| --- | --- |
| USB Vendor ID | `0x20A2` |
| USB Product ID (SM2 / SM2 Pro) | `0x0001` |
| USB Product ID (SM3) | `0x0002` (uses a different encapsulated host-driver IOCTL envelope; not covered here) |
| USB Class | Vendor-specific (`0xFF`), `bConfigurationValue=1`, single interface `#0` with Bulk OUT `0x02` and Bulk IN `0x81`, `iSerialNumber=0` (serial number comes from `0x83`, not USB string descriptors; verified on physical SM2 Pro FW `0x1070` and `smndis.sys` `FUN_1400063b8`) |
| Endpoint `wMaxPacketSize` | 64 bytes (USB Full Speed; discovered dynamically from the active interface descriptor) |
| USB Init / Control Transfers | Standard `GET_DESCRIPTOR(CONFIGURATION)` + `SELECT_CONFIGURATION` only. **No vendor-specific `CONTROL` transfers** are issued for `PID 0x0001` (verified from `smndis.sys` `FUN_140005cf8` / `FUN_1400063b8` / `FUN_14000d238`; `SET_FEATURE(0x2a)`/`0x15` and interrupt EP `0x83` are `PID 0x0002` SM3-only). |
| External power requirement | SM2 Pro requires external 12V power on OBD pin 16 (and GND on pins 4/5) to boot its application firmware. On USB 5V power alone the device may enumerate, but application commands on the bulk endpoints do not respond. |

### Bulk Transfer Chunking

Every command request and response is transmitted directly over the Bulk OUT (`0x02`) and Bulk IN (`0x81`) pipes with no extra USB-level encapsulation, no ZLP requirement, and no trailing CRC (verified from `smndis.sys` `FUN_140005e60`):

- **Host -> Device (Bulk OUT, `EP 0x02`):** single bulk write of `4 + payload_len` bytes (`URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER`, `TransferFlags = 0x00`, Windows IOCTL `0x222005`, 10 s timeout). No Zero-Length Packet (ZLP) is appended on 64-byte multiples.
- **Device -> Host (Bulk IN, `EP 0x81`):** read the first chunk of up to `wMaxPacketSize` (64) bytes (`TransferFlags = 0x03` = `USBD_TRANSFER_DIRECTION_IN | USBD_SHORT_TRANSFER_OK`, Windows IOCTL `0x22200A`). Validate the 4-byte header and extract `payload_len`. If `payload_len > (chunk_size - 4)`, issue follow-up Bulk IN read(s) for the remaining bytes (aligned up to a multiple of `wMaxPacketSize` under `libusb` to avoid overflow).
- **Pipe recovery:** on sync failure or stall, clear endpoint halts / reset the bulk pipes (`URB_FUNCTION_CLEAR_FEATURE_TO_ENDPOINT` / `IOCTL_INTERNAL_USB_RESET_PORT`, Windows IOCTL `0x22200E`, up to 10 retries with 300 ms delay) and retry the `0x86` echo probe.

## 2. Packet Framing

All transports (USB, Bluetooth RFCOMM, Wi-Fi Direct TCP) share the same 4-byte header format. Maximum payload length on SM2 / SM2 Pro is `0x100E` (4110 bytes; total frame 4114 bytes).

```text
Offset  Size  Type       Field
------  ----  ---------  ------------------------------------------------------
0       1     uint8      opcode (Host -> Device) or status (Device -> Host)
1       2     uint16 LE  payload_len (0..0x100E)
3       1     uint8      hdr_checksum = (byte[0] + byte[1] + byte[2] + 0x55) & 0xFF
4       N     bytes      payload (N == payload_len)
```

### Request / Response and Async Event Protocol (`0xFC`, `0xFD`, `0xFE`)

The adapter operates half-duplex per transaction, with asynchronous bus data piggybacked via status byte `0xFE`:

1. Host sends `[opcode][len_le][hdr_sum][payload]` (for any normal command `opcode not in {0xFC, 0xFD, 0xFE}`).
2. Host reads a reply frame `[status][resp_len][resp_sum][resp_payload]`:
   - If `status == 0xFE` (**async event packet**): host parses and buffers the TLV events in `resp_payload`, then continues reading the next reply until `status != 0xFE`.
     - **USB (`PID 0x0001`, `\\.\SmUsb000`):** verified from `sm2lib.dll` `FUN_10008000` and `FUN_100076f0` -- the host immediately issues the next Bulk IN read **without** sending `0xFC`.
     - **Bluetooth / Wi-Fi (`extra_caps & 0x04 != 0`):** the host sends a zero-length continuation packet `[0xFC, 0x00, 0x00, 0x51]` (`hdr_sum = (0xFC + 0x55) & 0xFF = 0x51`) before reading the next packet.
   - If `status == 0x00` (`SMSTATUS_SUCCESS`): command succeeded; `resp_payload` contains the command reply.
   - Otherwise (`status != 0x00` and `status != 0xFE`): command failed with `SMSTATUS` code `status`.
3. **Explicit async polling (`0xFD`, BT / Wi-Fi only):** when `extra_caps & 0x04 != 0` (set only by wireless transports, not SM2 / SM2 Pro USB where `extra_caps == 0`), the host may send `[0xFD, 0x00, 0x00, 0x52]` (`hdr_sum = (0xFD + 0x55) & 0xFF = 0x52`). Wireless adapters reply with `status == 0xFE` (`resp_len > 0` -> ingest and repeat `0xFD`; `resp_len == 0` -> queue drained); USB SM2 Pro echoes status `0xFD`.

### Async Event TLV Format (`status == 0xFE`)

The `0xFE` payload contains zero or more packed TLV records:

```text
Offset  Size  Type       Field
------  ----  ---------  -----------------------------------
0       1     uint8      event_type
1       1     uint8      reserved (0)
2       2     uint16 LE  event_len
4       M     bytes      event_data (M == event_len)
```

| `event_type` | Contents |
| --- | --- |
| `0x00` | CAN RX frames (16-byte-aligned records; `uint16 @ +2` bits `0..1` select `can_bus` `0..2`; see Section 6) |
| `0x01` | SUART / K-Line RX 16-bit words (`uint16 LE` array; see Section 8) |
| `0x02` | J1850 RX frames (15-byte records: `[flags:1][len:1][extra:1][data:12]`) |
| `0x13` | 20-byte FIFO status block (`10 x uint16 LE`; see Section 5) |

## 3. Status Codes (`SMSTATUS`)

| Code | Name | Meaning |
| --- | --- | --- |
| `0x00` | `SMSTATUS_SUCCESS` | Command completed successfully |
| `0x01` | `SMSTATUS_INVALID_PARAMETER` | Invalid argument, range, pin, or frame length |
| `0x02` | `SMSTATUS_TXTIMEOUT` | Bus transmit timeout |
| `0x03` | `SMSTATUS_INVALID_RESPONSE` | Malformed or unexpected device response |
| `0x04` | `SMSTATUS_INVALID_INTERFACE` | Invalid transport interface |
| `0x05` | `SMSTATUS_RADIOLINK_DENIED` | Wireless link rejected |
| `0x06` | `SMSTATUS_UNSUCCESSFUL` | Generic operation failure |
| `0x07` | `SMSTATUS_APPINITFAILED` | Application firmware init/boot failed |
| `0x08` | `SMSTATUS_REQUEST_REJECTED` | Request rejected by adapter state |
| `0x09` | `SMSTATUS_DEVICE_NOT_FOUND` | Device disconnected or I/O error |
| `0x0A` | `SMSTATUS_ABORTED` | Operation aborted |
| `0x0B` | `SMSTATUS_NO_RESPONSE` | ECU / bus did not respond (timeout) |
| `0x0C` | `SMSTATUS_LOW_RESOURCES` | Out of buffers / FIFO slots |
| `0x0D` | `SMSTATUS_NO_RADIO_DONGLE_FOUND` | No wireless dongle found |
| `0x0E` | `SMSTATUS_OPERATION_WAS_NEVER_PERFORMED` | Prerequisite operation missing |
| `0x0F` | `SMSTATUS_FILE_IO_ERROR` | Host file I/O error |
| `0x10` | `SMSTATUS_INVALID_LENGTH` | Invalid packet or data length |
| `0x16` | `SMSTATUS_NO_USB_HOST_HARDWARE_FOUND` | USB host unavailable |
| `0x18` | `SMSTATUS_UNSUPPORTED` | Feature not supported by firmware/hardware |
| `0x1A` | `SMSTATUS_DEVICE_IN_USE_BY_ANOTHER_PROCCESS` | Device already claimed exclusively |
| `0x21` | `SMSTATUS_WIRELESS_CREDENTIALS_WRONG` | Wireless authentication failed |

## 4. Handshake and Device Management Commands

### `0x86` -- Echo / Sync Ping

- **Request:** `N` bytes (`0 <= N <= 0x100E`). During USB open, host sends 4 bytes containing a big-endian `uint32` timestamp.
- **Response (`status=0x00`):** identical `N` bytes echoed verbatim.

### `0x83` -- Get Device Info

- **Request:** empty (`len = 0`).
- **Response (`status=0x00`):** variable-length binary descriptor (up to `>= 0x42` bytes):

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| `0x00` | 4 | `uint32 LE` | `serial_number` |
| `0x04` | 4 | `uint32 LE` | `fw_version_minor_or_build` (present if `len >= 12`) |
| `0x08` | 4 | `uint32 LE` | `boot_version` (present if `len >= 12`) |
| `0x0C` | 4 | `uint32 LE` | `app_version` (`0xFFFFFFFF` if app not loaded; present if `len >= 16`) |
| `0x10` | 1 | `uint8` | `hw_type`: `0`/`1` = SM2, `2`/`3` = SM2 Pro, `5` = SM3 (present if `len >= 17`) |
| `0x11` | 1 | `uint8` | `hw_flags` (present if `len >= 18`) |
| `0x12` | 48 | `bytes` | Extended capability / interface metadata blocks (3 x 16-byte blocks when `len >= 0x22`, `0x32`, `0x42`) |

Derived host-side capability flags by `hw_type`:
- `hw_type == 1` (SM2): `cap_mask = 0xE001FFF3`, `extra_caps = 0x0000`
- `hw_type in {2, 3}` (SM2 Pro): `cap_mask = 0xFFE1FFFF`, `extra_caps = 0x0000`
- `hw_type == 5` (SM3): `cap_mask = 0xFFE1FFFF`, `extra_caps = 0x0003`

### `0x88` -- Start / Initialize Application

- **Request:** empty (`len = 0`).
- **Response:** `status == 0x00` (or `0x01` if already initialized; `0x08` maps to `SMSTATUS_APPINITFAILED`).

### `0x20` -- Read Battery and Programming Voltages (`READ_VBATT` / `READ_PROG_VOLTAGE`)

- **Request:** empty (`len = 0`).
- **Response (`status=0x00`, 4 bytes):**

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| `0x00` | 2 | `uint16 LE` | `vbatt_mv` -- OBD pin 16 battery voltage in millivolts (`READ_VBATT`) |
| `0x02` | 2 | `uint16 LE` | `vprog_mv` -- Measured Vprog output voltage in millivolts (`READ_PROG_VOLTAGE`) |

### `0x53` -- Clear Hardware FIFOs (`Clear_FifoV2`)

- **Request (2 bytes):** `uint16 LE` bitmask `clear_mask`:

| Bit | Mask | Target FIFO |
| --- | --- | --- |
| 0 | `0x0001` | SUART TX FIFO |
| 1 | `0x0002` | SUART RX FIFO |
| 2 | `0x0004` | J1850 TX FIFO |
| 3 | `0x0008` | J1850 RX FIFO |
| 4 | `0x0010` | CAN0 TX FIFO |
| 5 | `0x0020` | CAN0 RX FIFO |
| 6 | `0x0040` | CAN1 TX FIFO |
| 7 | `0x0080` | CAN1 RX FIFO |
| 8 | `0x0100` | CAN2 TX FIFO |
| 9 | `0x0200` | CAN2 RX FIFO |

- **Response (`status=0x00`, 4 or 20 bytes):** SM2 Pro firmware (`app_version 0x1070`) returns a compact 4-byte reply `[can0_tx_free:u16 LE][can0_rx_queued:u16 LE]`; newer/other firmware revisions may return the full 20-byte FIFO status block.

## 5. Adapter Configuration Transaction (`0x50`, `0x51`, `0x52`)

All bus parameters, pin multiplexer routes, Vprog/Vgnd switches, PWM outputs, SUART/K-Line settings, CAN bitrates, periodic TX slots, and CAN acceptance / ISO-TP Flow Control filters are committed atomically by sending three sequential commands:

1. **`0x50`** -- Global + Vprog/Vgnd + SUART + J1850 + PWM0/PWM1 + CAN0 (`0x130 + can0.num_filters * 0x3B` bytes)
2. **`0x51`** -- CAN1 (`0xB8 + can1.num_filters * 0x3B` bytes)
3. **`0x52`** -- CAN2 (`0xB8 + can2.num_filters * 0x3B` bytes)

`0x52` returns the **20-byte FIFO Status Block** (`10 x uint16 LE`):

| Offset | Field |
| --- | --- |
| `0x00` | `can0_tx_free_blocks` (16-byte blocks) |
| `0x02` | `can0_rx_queued` |
| `0x04` | `can1_tx_free_blocks` |
| `0x06` | `can1_rx_queued` |
| `0x08` | `can2_tx_free_blocks` |
| `0x0A` | `can2_rx_queued` |
| `0x0C` | `suart_tx_free_words` |
| `0x0E` | `suart_rx_queued_words` |
| `0x10` | `j1850_tx_free` |
| `0x12` | `j1850_rx_queued` |

### `0x50` Wire Payload Layout (`0x130` Fixed Bytes + `can0.num_filters * 0x3B`)

| Wire Offset | Size | Type | Field |
| --- | --- | --- | --- |
| `0x00` | 1 | `uint8` | `global_mode` (`0..2`, default `0`; `VKL` voltage override) |
| `0x01` | 1 | `uint8` | `global_flags`: bit 1 (`0x02`) = async push enable (only when `extra_caps & 0x04`, i.e. BT / Wi-Fi; `0` on SM2 / SM2 Pro USB); bit 2 (`0x04`) = force-enable internal 120-ohm termination resistor on CAN pins 6/14 (`Can6_14ResistorMode == 2`); bit 3 (`0x08`) = SM3-only interrupt mode (`extra_caps & 0x02`; rejected on SM2 / SM2 Pro USB) |
| `0x02` | 1 | `uint8` | `kline_pullup_mode` (`0..3`, default `0`; 2-bit `PULLUP` override mask) |
| `0x03` | 4 | `uint32 LE` | `reserved` (`0`) |
| `0x07` | 1 | `uint8` | `aux_pin0` (`0..18`, default `0`) |
| `0x08` | 1 | `uint8` | `aux_pin1` (`0..18`, default `0`) |
| `0x09` | 2 | `uint16 LE` | `vprog_mv` (`0` or `5000..24000` mV; max `0x5DC0`) |
| `0x0B` | 2 | `uint16 LE` | `vprog_pin_mask` (`1 << pin`, at most one bit set; allowed bits mask `0x7B41`: pins `{0, 6, 8, 9, 11, 12, 13, 14}`) |
| `0x0D` | 2 | `uint16 LE` | `vgnd_pin_mask` (`1 << pin`; J2534 allowed pins `{1, 9, 12, 15}`; bits `0x0031` forbidden; must satisfy `(vprog_pin_mask & vgnd_pin_mask) == 0`) |
| `0x0F` | 2 | `uint16 LE` | `vprog_reserved` (`0`) |
| `0x11` | 27 | `SuartConfig` | SUART / K-Line configuration block (see below) |
| `0x2C` | 45 | `bytes` | J1850 configuration block (zeroed when unused) |
| `0x59` | 14 | `PwmConfig` | PWM0: `[flags:1][pin:1][period_ns:4][ontime_ns:4][extra_ns:4]` |
| `0x67` | 14 | `PwmConfig` | PWM1: `[flags:1][pin:1][period_ns:4][ontime_ns:4][extra_ns:4]` |
| `0x75` | 3 | `bytes` | `ndis_config` (`[enabled:u16 LE][eth_option:u8]`, used by `BusDriverNDIS` / DoIP; `0` when unused) |
| `0x78` | 184 | `CanBusHeader` | CAN0 controller header (`0xB8` bytes) |
| `0x130` | `N * 59` | `CanFilter[N]` | CAN0 hardware filters (`N = can0.num_filters`, `0 <= N <= 64`) |

### `SuartConfig` Block (`0x1B` = 27 Bytes, at `0x50` Offset `0x11`)

| Rel Offset | Size | Type | Field |
| --- | --- | --- | --- |
| `0x00` | 1 | `uint8` | `enabled` (`0` or `1`) |
| `0x01` | 4 | `uint32 LE` | `baudrate` (`1..251000` bps; e.g. `10400`) |
| `0x05` | 1 | `uint8` | `tx_pin` (OBD pin `1..15`, e.g. `7` for K-Line; `0` if mode bits `0..2` are `2` or `4`) |
| `0x06` | 1 | `uint8` | `rx_pin` (OBD pin `1..15`, e.g. `7` for K-Line) |
| `0x07` | 1 | `uint8` | `l_pin` (OBD pin `1..15`, e.g. `15` for L-Line; `0` = K-Line only) |
| `0x08` | 1 | `uint8` | `mode` (`1` = SCI / GM-UART, `2` = alt, `3` = ISO9141 / ISO14230) |
| `0x09` | 2 | `uint16 LE` | `p4_min_ms` (`0..1000` ms; inter-byte TX spacing; J2534 half-ms converted as `(v + 1) // 2`) |
| `0x0B` | 2 | `uint16 LE` | `p3_min_ms` (`0..6500` ms; inter-message gap; clamped `>= p1_max_ms` unless overridden) |
| `0x0D` | 2 | `uint16 LE` | `p2_or_reserved` (`0..6500` ms) |
| `0x0F` | 1 | `uint8` | `data_bits` (`8` or `7`) |
| `0x10` | 2 | `uint16 LE` | `flags`: bits `0..2` = `3` to remap K-Line pins 6/14 via CAN transceiver (`SM_ISO_PINS_06_14_REMAP_TO_CAN`); bit 4 (`0x0010`) = odd parity; bit 5 (`0x0020`) = even parity |
| `0x12` | 2 | `uint16 LE` | `rx_timeout_ms` (`0..6500`, default `6500` = `0x1964`) |
| `0x14` | 2 | `uint16 LE` | `w_timeout_ms` (`0..6500`, default `300` = `0x012C`) |
| `0x16` | 2 | `uint16 LE` | `p1_max_ms` (`0..6500` ms; RX inter-byte timeout generating `0x1000` message-end marker) |
| `0x18` | 3 | `bytes` | `reserved` (`0`) |

### `CanBusHeader` Block (`0xB8` = 184 Bytes)

Used at `0x50` offset `0x78` (CAN0), `0x51` offset `0x00` (CAN1), and `0x52` offset `0x00` (CAN2):

| Rel Offset | Size | Type | Field |
| --- | --- | --- | --- |
| `0x00` | 1 | `uint8` | `enabled` (`0` or `1`) |
| `0x01` | 1 | `uint8` | `mode` (`0` = legacy `0x0A` / `0x0B`, `2` = J2534 shuttle `0x1C`) |
| `0x02` | 1 | `uint8` | `pin_mux` (see Pin Multiplexer table below) |
| `0x03` | 1 | `uint8` | `flags` (bit 0 = `listen_only`; range `0..3`) |
| `0x04` | 4 | `uint32 LE` | `bitrate` (`10000..4000000` bps) |
| `0x08` | 4 | `uint32 LE` | `fd_data_bitrate` (`0` for classic CAN, or CAN-FD data phase bitrate) |
| `0x0C` | 1 | `uint8` | `num_filters` (`0..64`) |
| `0x0D` | 1 | `uint8` | `reserved` (`0`) |
| `0x0E` | 2 | `uint16 LE` | `tx_timeout_param` (`0..6500` ms; `10` in J2534 mode, e.g. `1000` for `0x0B` sync ISO-TP) |
| `0x10` | 2 | `uint16 LE` | `rx_timeout_param` (`0..6500` ms; `10` in J2534 mode; controls `0x0B` ECU response timeout) |
| `0x12` | 2 | `uint16 LE` | `extra_timeout_param` (`0..6500`, `0` in J2534 mode) |
| `0x14` | 4 | `bytes` | `reserved` (`0`) |
| `0x18` | 160 | `Periodic[10]` | 10 hardware periodic CAN TX slots, 16 bytes each: `[interval_ms:u16][flags:u8][dlc:u8 (<=8)][can_id:u32][data:8]` (`flags` uses the same TX bit layout as `0x1C`: `0x02` ext addr, `0x20` FD BRS, `0x40` FD format) |

### Pin Multiplexer Routing Table (SM2 Pro, `hw_type=2/3`)

| Controller | `pin_mux` Value | OBD-II Pins (High / Low) | Protocol Use |
| --- | --- | --- | --- |
| CAN0 (`bus=0`) | `1` | Pins `6` / `14` (`0x060E`) | Standard HS-CAN / ISO15765 |
| CAN0 (`bus=0`) | `3` | Pin `1` / GND (`0x0100`) | GM Single-Wire CAN (SW-CAN) |
| CAN1 (`bus=1`) | `2` | Pins `3` / `11` (`0x030B`) | Secondary MS-CAN / HS-CAN |
| CAN1 (`bus=1`) | `5` | Pins `13` / `12` (`0x0D0C`) | Alt CAN (pin 13 = CAN-H, pin 12 = CAN-L) |
| CAN1 (`bus=1`) | `6` | Pins `12` / `13` (`0x0C0D`) | Alt CAN (pin 12 = CAN-H, pin 13 = CAN-L) |
| SUART (K-Line) | `tx_pin`, `rx_pin`, `l_pin` | Default `7` / `15` (`0x070F`); any pair from `{1,2,3,6,7,8,9,10,11,12,13,14,15}` (and `l_pin=0` for K-Line only) | ISO9141 / ISO14230 / KWP2000 |
| Vprog (5..24V) | `vprog_pin_mask` | `1 << pin` for `pin in {0 (AUX), 6, 8, 9, 11, 12, 13, 14}` | `PassThruSetProgrammingVoltage` (single pin active) |
| Vgnd (Short to GND) | `vgnd_pin_mask` | `1 << pin` for `pin in {1, 9, 12, 15}` | `PassThruSetProgrammingVoltage(SHORT_TO_GROUND)` |

### `CanFilter` Entry (`0x3B` = 59 Bytes)

Appended immediately after `CanBusHeader` (`num_filters` entries, max 64 per CAN bus):

| Rel Offset | Size | Type | Field |
| --- | --- | --- | --- |
| `0x00` | 4 | `uint32 LE` | `mask_id \| 0x80000000` (bit 31 always set on mask; bits `0..28` = 29-bit mask or `0..10` = 11-bit mask) |
| `0x04` | 4 | `uint32 LE` | `pattern_id` (bit 31 = `1` for 29-bit extended ID, `0` for 11-bit standard ID) |
| `0x08` | 1 | `uint8` | `mask_ext_addr` (extended ISO-TP address byte mask) |
| `0x09` | 1 | `uint8` | `pattern_ext_addr` (extended ISO-TP address byte pattern) |
| `0x0A` | 1 | `uint8` | `filter_type`: `0` = `PASS_FILTER`, `1` = `BLOCK_FILTER`, `2` = `FLOW_CONTROL_FILTER` (hardware ISO-TP) |
| `0x0B` | 1 | `uint8` | `flow_control_ext_addr` (for `filter_type == 2`) |
| `0x0C` | 4 | `uint32 LE` | `flow_control_id` (TX CAN ID for `filter_type == 2`; bit 31 = 29-bit flag) |
| `0x10` | 4 | `uint32 LE` | `iso_flags` (bit 11 `0x0800` = enable HW FC; bit 7 `0x0080` = OEM-app quirk flag; bit 6 `0x0040` = `ISO15765_FRAME_PAD`; bit 5 `0x0020` = `ISO15765_ADDR_TYPE`; bit 0 `0x0001` = override TX BS; bit 1 `0x0002` = override TX STmin; bit 2 `0x0004` = override RX BS; bit 3 `0x0008` = override RX STmin) |
| `0x14` | 4 | `uint32 LE` | `n_as_us` (`N_As` TX timeout in microseconds; default `1000000`) |
| `0x18` | 4 | `uint32 LE` | `n_bs_us` (`N_Bs` wait-for-FC timeout in microseconds; default `1000000`) |
| `0x1C` | 4 | `uint32 LE` | `n_cs_us` (`N_Cs` inter-CF TX delay in microseconds; default `0`; J2534 param `0x30`) |
| `0x20` | 1 | `uint8` | `tx_bs_override` (used if `iso_flags & 0x0001`) |
| `0x21` | 1 | `uint8` | `tx_stmin_override` (used if `iso_flags & 0x0002`) |
| `0x22` | 1 | `uint8` | `reserved_ff` (always `0xFF` in `smj2534.dll` `FUN_10037e10`) |
| `0x23` | 4 | `uint32 LE` | `n_ar_us` (`N_Ar` RX FC TX timeout in microseconds; default `1000000`) |
| `0x27` | 4 | `uint32 LE` | `n_cr_us` (`N_Cr` consecutive-frame RX timeout in microseconds; default `1000000`) |
| `0x2B` | 4 | `uint32 LE` | `n_br_us` (`N_Br` delay before MCU transmits FC in microseconds; default `0`; J2534 param `0x2A`) |
| `0x2F` | 4 | `uint32 LE` | `wft_timeout_us` (`max(n_ar_us // 3, 1000)`) |
| `0x33` | 4 | `uint32 LE` | `max_rx_pdu_size` (`0x0FFF` for classic CAN; `0x101C - ext_addr` for CAN-FD ISO-TP) |
| `0x37` | 1 | `uint8` | `wft_max` (`ISO15765_WFT_MAX`, default `0`) |
| `0x38` | 1 | `uint8` | `rx_bs` (Flow Control Block Size sent by MCU, used if `iso_flags & 0x0004`) |
| `0x39` | 1 | `uint8` | `rx_stmin` (Flow Control STmin sent by MCU, used if `iso_flags & 0x0008`) |
| `0x3A` | 1 | `uint8` | `pad_byte` (`ISO15765_PAD_VALUE`, default `0x00`) |

## 6. CAN Bus Commands (`0x1C`, `0x0A`)

### `0x1C` -- CAN Shuttle J2534 (Primary Streaming CAN / CAN-FD Interface)

Transfers a batch of TX CAN frames to one controller and fetches queued RX frames plus the 20-byte FIFO status block in a single USB transaction.

- **Request:**
  - `offset 0` (`uint8`): `bus_idx` (`0` = CAN0, `1` = CAN1, `2` = CAN2)
  - `offset 1` (`uint16 LE`): `max_rx_frames` (`0..0xFFFF`)
  - `offset 3..`: zero or more **16-byte-aligned CAN frame records**

- **Response (`status=0x00`):**
  - `offset 0..19`: 20-byte FIFO status block (`10 x uint16 LE`)
  - `offset 20..`: zero or more **16-byte-aligned CAN frame records**

- **16-Byte-Aligned CAN Frame Record:**
  For a frame with payload length `dlc` (`0..8` for classic CAN; `12, 16, 20, 24, 32, 48, 64` for CAN-FD with `flags & 0x40`):
  - Number of 16-byte blocks: `blocks = ((dlc + 7) >> 4) + 1` (total record size = `blocks * 16` bytes: 16 bytes for `0..8` B classic CAN; 32..80 bytes for CAN-FD).
  - `word0` (`uint32 LE` at `+0`):
    - byte 0: `dlc` (actual data length in bytes)
    - byte 1: `flags`:
      - `0x02`: `ISO15765_ADDR_TYPE` (extended addressing, J2534 `0x00000080`)
      - `0x20`: `CAN_FD_BRS` (Bit Rate Switch, J2534 `0x00080000`, TX and RX)
      - `0x40`: `CAN_FD_FORMAT` (FD frame format, J2534 `0x00100000`, TX and RX)
      - `0x80`: `CAN_FD_ESI` (Error State Indicator, J2534 `0x00200000`, RX-only)
    - bytes 2..3 (`uint16 LE`, RX in `0xFE` events): bits `0..1` = `bus_idx` (`0..2`)
  - `word1` (`uint32 LE` at `+4`): `wire_can_id`:
    - Bit 31 (`0x80000000`): `1` = 29-bit extended ID, `0` = 11-bit standard ID
    - Bit 29 (`0x20000000`): direction-dependent flag (not CAN RTR):
      - **TX (`0x1C` request):** `1` = `SW_CAN_HV_TX` (Single-Wire CAN High-Voltage wakeup transmit, J2534 `TxFlags` bit 10 = `0x00000400`)
      - **RX (`0x1C` reply / `0xFE` event):** `1` = **adapter-synthesized ISO-TP / periodic status notification frame** (not a bus frame; dispatched by `BusDriverCAN::poll` `FUN_1002a010` to `FUN_10036f90`), where `data[1]` identifies the event:
        - `0x01`: hardware ISO-TP multi-frame TX failed / aborted (`ISOTP_TX_ERROR`, e.g. `N_Bs` timeout / FC OVFLW; `FUN_10036f90` -> `FUN_10036130(..., 0)`)
        - `0x02`: hardware ISO-TP multi-frame TX complete (`ISOTP_TX_DONE`; `FUN_10036f90` -> `FUN_10036130(..., 1)` emitting J2534 `TX_INDICATION`; verified on physical SM2 Pro + ECU)
        - `0x03`: hardware ISO-TP multi-frame RX aborted / timed out (`ISOTP_RX_ERROR`, e.g. `N_Cr` timeout)
        - `0x04`: hardware periodic TX slot `data[2]` fired (`PERIODIC_TX_FIRED`, `FUN_100380f0`)
    - Bits `0..28` (or `0..10`): CAN arbitration ID
  - `data` (at `+8`): `dlc` payload bytes, zero-padded to the 16-byte record boundary.

> **TX FIFO backpressure & loopback:** `canN_tx_free_blocks` in the 20-byte FIFO status counts free **16-byte blocks** (`sm2lib_138` rejects any `0x1C` batch whose total block count exceeds `canN_tx_free_blocks` or `(MAX_PAYLOAD_SIZE - 3) // 16 = 256`). The adapter does **not** echo transmitted CAN frames back on `0x1C`; J2534 `LOOPBACK` (`TX_MSG_TYPE`) is synthesized on the host (`FUN_10033c00` / `FUN_10033ae0`).

> **Timestamps:** The SM2 / SM2 Pro wire protocol does not carry hardware timestamps in `0x1C`, `0x1D`, or `0xFE` records. The vendor J2534 driver assigns host timestamps (`timeGetTime() * 1000` in microseconds) when enqueuing received messages. `nulz-sm2` anchors wall-clock timestamps to `time.monotonic()` once (avoiding NTP jumps) and paces multi-frame `0x1C` batches monotonically across their `(prev_poll, now]` USB poll window while preserving genuine bus silences observed across empty polls.

### `0x0A` -- Legacy Classic CAN Exchange

- **Request:** `[bus_idx:u8 (0..1)][max_rx:u16 LE][13-byte frames...]` where each frame is `[wire_can_id:u32 LE][dlc:u8 (0..8)][data:8]`.
- **Response (`status=0x00`):** `[13-byte frames...]`.

## 7. Hardware ISO-TP (`ISO15765`) Architecture

SM2 Pro supports **two** hardware ISO-TP mechanisms:

### Mode A: J2534 MCU Flow-Control Offload (`0x50`–`0x52` `filter_type=2` + `0x1C`)

This is the architecture used by `smj2534.dll` (`ChannelISO15765Base`):

- **MCU responsibility:** When a `CanFilter` with `filter_type = 2` (`FLOW_CONTROL_FILTER`) and `iso_flags & 0x0800` is installed in `0x50`–`0x52`, the adapter MCU intercepts matching ISO-TP First Frames (`PCI = 0x10..0x1F`) and **immediately transmits the Flow Control frame (`30 BS STmin`) on `flow_control_id` in hardware** without USB round-trip latency. On multi-frame TX bursts queued via `0x1C`, the MCU intercepts incoming ECU Flow Control frames (`BS`, `STmin`, `WAIT`, `N_Bs`, `N_Cs`) and paces Consecutive Frames in hardware.
- **Host responsibility:** The host segments outgoing PDUs into SF / FF + CF frames pushed over `0x1C` and reassembles incoming SF / FF + CF frames delivered via `0x1C` / `0xFE` into complete PDUs (handling `NRC 0x78` `ResponsePending` and upper-layer timeouts).

### Mode B: Synchronous Single-Call On-Chip ISO-TP (`0x0B`)

Exposed by `sm2lib.dll` (`sm2lib_1105`) for single-transaction hardware ISO-TP (up to 4095 bytes). Requires CAN0 to be enabled in `0x50` with a `PASS` acceptance filter matching `rx_can_id` (not `FLOW_CONTROL`, which routes FF frames to the `0x1C` J2534 RX FIFO) and `rx_timeout_param` set to the desired ECU response timeout in milliseconds.

- **Request (`15 + len(pdu)` bytes):**

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| `0x00` | 1 | `uint8` | `flags` (bit 0 `0x01`: extended addressing; bit 1 `0x02`: wait for RX response PDU) |
| `0x01` | 4 | `uint32 LE` | `tx_can_id` (bit 31 = 29-bit ID; bit 29 = `SW_CAN_HV_TX`) |
| `0x05` | 1 | `uint8` | `tx_ext_addr` |
| `0x06` | 4 | `uint32 LE` | `rx_can_id` (bit 31 = 29-bit ID) |
| `0x0A` | 1 | `uint8` | `rx_ext_addr` |
| `0x0B` | 4 | `uint32 LE` | `primary_tx_id` (mirrors `tx_can_id` for physical addressing) |
| `0x0F` | `N` | `bytes` | `pdu` (`0 <= N <= 4095`) |

- **Response (`status=0x00`, `5 + len(rx_pdu)` bytes when `flags & 0x02`):**
  - `offset 0..3` (`uint32 LE`): `rx_can_id`
  - `offset 4` (`uint8`): `rx_ext_addr`
  - `offset 5..`: `rx_pdu` (if `resp_len < 6`, maps to `SMSTATUS_NO_RESPONSE`)

## 8. K-Line / SUART Commands (`0x1D`, `0x04`, `0x10`, `0x08`)

### `0x1D` -- SUART Shuttle (K-Line Streaming Byte I/O)

- **Request (`4 + 2 * num_tx_words` bytes):**
  - `offset 0` (`uint8`): `flags` (`0`)
  - `offset 1` (`uint8`): `reserved` (`0`)
  - `offset 2..3` (`uint16 LE`): `max_rx_words`
  - `offset 4..`: `uint16 LE` TX words: each byte `b` is encoded as `0x8000 | (b & 0xFF)`.
- **Response (`status=0x00`, `20 + 2 * num_rx_words` bytes):**
  - `offset 0..19`: 20-byte FIFO status block
  - `offset 20..`: `uint16 LE` RX words:
    - `word & 0x8000 != 0`: received data byte = `word & 0xFF`
    - `word & 0x1000 != 0`: inter-message gap (`P1_MAX` expired -> flush accumulated K-Line frame)
    - `word & 0x4000 != 0`: K-Line `RX_BREAK` condition (J2534 `RxStatus = 0x0004`, zero-length event)
    - `word & 0x2000 != 0`: UART framing / error flag (suppressed by `smj2534.dll`)
    - `word & 0x0800 != 0`: auxiliary line status marker (ignored by ISO 9141 / ISO 14230 channels)

### `0x04` -- K-Line 5-Baud Init (`FIVE_BAUD_INIT`)

- **Request (19 bytes):**

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| `0x00` | 4 | `uint32 LE` | `flags`: bit 0 = `iso9141_mode`; bit 1 = `auto_baud_detect`; bit 2 = `skip_inv_kb2_ack` / `no_addr_ack`; bit 3 = `no_sync_wait` |
| `0x04` | 1 | `uint8` | `target_address` (e.g. `0x33` for OBD-II, `0x01`..`0xFF`) |
| `0x05` | 1 | `uint8` | `bit_count` (`8`) |
| `0x06` | 1 | `uint8` | `extra_rx_bytes` (`0` or `1`; `0` for `NO_INV_ADDR`) |
| `0x07` | 2 | `uint16 LE` | `w1_max_ms` (default `300`, max `6500`) |
| `0x09` | 2 | `uint16 LE` | `w2_max_ms` (default `500`, max `6500`) |
| `0x0B` | 2 | `uint16 LE` | `w3_max_ms` (default `300`, max `6500`) |
| `0x0D` | 2 | `uint16 LE` | `w4_max_ms` (default `300`, max `6500`) |
| `0x0F` | 2 | `uint16 LE` | `w4_min_ms` (default `35`, max `6500`) |
| `0x11` | 2 | `uint16 LE` | `w5_ms` (default `50`, max `6500`) |

- **Response (`status=0x00`):**
  - If `resp_len == 0`: `SMSTATUS_NO_RESPONSE`
  - `offset 0..3` (`uint32 LE`): `detected_baudrate` (valid when `flags & 2`)
  - `offset 4` (`uint8`): `kb1` (Keyword Byte 1)
  - `offset 5` (`uint8`): `kb2` (Keyword Byte 2)
  - `offset 6` (`uint8`): `extra_len` (`0..64`)
  - `offset 7..`: `extra_bytes` (e.g., inverted target address echo)

### `0x10` / `0x08` -- K-Line Fast Init (`FAST_INIT`, ISO14230 / KWP2000)

- **Opcode `0x10` (explicit timings, `8 + len(tx_msg)` bytes):**
  - `offset 0..1` (`uint16 LE`): `t_idle_ms` (default `300`, max `6500`)
  - `offset 2..3` (`uint16 LE`): `t_inil_ms` (default `25`, max `6500`)
  - `offset 4..5` (`uint16 LE`): `t_wup_ms` (default `50`, max `6500`)
  - `offset 6..7` (`uint16 LE`): `max_rx_bytes` (`0` = TX only, else max response length e.g. `0x1020`)
  - `offset 8..`: `tx_msg` (StartCommunication frame, with 8-bit modular sum checksum appended unless `no_checksum=True`)
- **Opcode `0x08` (adapter default timings, `2 + len(tx_msg)` bytes):**
  - `offset 0..1` (`uint16 LE`): `max_rx_bytes`
  - `offset 2..`: `tx_msg`
- **Response (`status=0x00`):** raw ECU response bytes (empty -> `SMSTATUS_NO_RESPONSE`). When `no_checksum=False`, the last byte is verified against `sum(resp[:-1]) & 0xFF` and stripped by the host.

### `0x13` -- Extended 5-Baud Init (`KLINE_FIVE_BAUD_INIT_V2`, `sm2lib_119`)

- **Request (19 bytes):**
  - `offset 0` (`uint8`): `target_address`
  - `offset 1` (`uint8`): `bit_count`
  - `offset 2..5` (`uint32 LE`): `flags` (bit 0, bit 1 = auto-baud)
  - `offset 6` (`uint8`): `reserved`
  - `offset 7..18` (`6 x uint16 LE`): timing parameters (defaults: `10, 400, 200, 200, 1, 1000`)
- **Response (`status=0x00`):** `[kb1:1][kb2:1][detected_baudrate:u32 LE][extra_len:1][extra_bytes...]`

## 9. Verification Status, Known Gaps, and Out-of-Scope Features

This specification was derived from static reverse engineering of `smndis.sys` (v1.00.00.18), `sm2lib.dll`, and `smj2534.dll` (v1.0.0.124) and validated on physical **SM2 Pro** hardware (`hw_type=2`, `app_version=0x1070`) over native macOS `libusb` against a live 500 kbps CAN bench ECU.

### Verified on Physical SM2 Pro Hardware (macOS `libusb`)

- USB enumeration (`VID=0x20A2`, `PID=0x0001`, `bConfigurationValue=1`, EP `0x02` OUT / `0x81` IN, `wMaxPacketSize=64`, `iSerialNumber=0`), `0x86` echo across 4..4110 B (including 64B / 128B boundaries), `0x83` `GetDeviceInfo`, `0x88` `init_app`, `0x20` `READ_VBATT` / `READ_PROG_VOLTAGE`.
- `0x50`–`0x52` config commits (CAN0 6/14, CAN1 3/11, 13/12, 12/13, CAN-FD 500k/2M, SUART K-Line 7/15, 120-ohm termination toggle `global_flags & 0x04`), `0x53` `Clear_FifoV2` (4-byte reply), and `0x1C` / `python-can` live CAN bus reception + hardware acceptance filtering.
- Hardware ISO-TP in both `j2534_hw_fc` (`filter_type=2` MCU Flow Control: single-frame, multi-frame RX, multi-frame TX, `+0x1C` `N_Cs` / `+0x2B` `N_Br` timing offsets, `0x02` `ISOTP_TX_DONE`, and `0x03` `ISOTP_RX_ERROR`) and `sync_0b` (`0x0B` single-frame, multi-frame RX, and multi-frame TX).

### Pending Hardware Bench Verification

- **Live K-Line ECU, CAN-FD bus traffic, and Vprog multimeter check:** SUART/K-Line config + `0x1D` and CAN-FD config are accepted by the SM2 Pro MCU, while live K-Line `0x04`/`0x10`/`0x1D` ECU exchange, live CAN-FD bus traffic, and physical multimeter verification of Vprog (`5..24V`) / Vgnd switching on AUX and OBD pins have not yet been run on a K-Line/CAN-FD bench.

### Partially Decoded Fields in Implemented Commands

- **`0x50` global prefix:** Exact voltage/resistor levels behind `global_mode` (`VKL` override `0..2`), `kline_pullup_mode` (`PULLUP` 2-bit override mask `0..3`), and `aux_pin0` / `aux_pin1` (`0..18`) (handled inside obfuscated `.reloc` IOCTL handlers `0x9D845F3`/`0x9D845F4` in `smj2534.dll`).
- **CAN controller config:** `CanBusHeader.flags` bit 1 (`0x02`) and `extra_timeout_param` (`0` in J2534 mode).
- **`0x1C` / `0xFE` unused flag bits:** `word0` flag bits `0x01` (raw-CAN bypass on ISO-TP channel), `0x04`, `0x08`, `0x10`, and upper bits `word0[18..31]`.
- **CAN-FD ISO-TP TX:** `Sm2IsoTpChannel` supports ISO 15765-2:2016 CAN-FD SF and 32-bit FF decoding on RX, while TX segmentation currently emits classic 8-byte ISO-TP frames (up to 4095 bytes).
- **Synchronous `0x0B` edge cases:** Functional addressing (`primary_tx_id != tx_id`) and MCU-side `NRC 0x78` handling inside `0x0B`.
- **`0x83` extended tail (`0x12..0x41`):** Three 16-byte blocks (absent in 18-byte SM2 Pro `0x1070` replies) are preserved in `DeviceInfo.raw_payload` without field-level decoding.
- **Rare `SMSTATUS` codes:** Codes outside the explicit `sm2lib.dll` / `smj2534.dll` mappings (`0x11..0x15`, `0x19`, `0x1B..0x20`, `>0x21`) are surfaced as raw integer codes in `Sm2StatusError` (`0x17` raises `Sm2DisconnectedError`).

### Intentionally Out of Scope

- **Scanmatik 3 (`PID 0x0002`):** Uses a different encapsulated USB host-driver envelope (`\\.\SmUsb_PID_0002_NNN`).
- **Non-USB transports:** Bluetooth RFCOMM, Wi-Fi Direct (`DIRECT-SCANMATIK-#`), and virtual COM-port discovery/auth.
- **J1850 VPW / PWM (`0x09`, `0x1E`):** Config block (`0x50` offset `0x2C`, 45 bytes) is zero-filled; `0xFE` TLV `0x02` is parsed only as raw 15-byte records.
- **DoIP / ISO 13400-3 (`ChannelNDIS`, `0x29`):** Only the 3-byte `0x50` offset `0x75` config tail is documented.
- **Legacy K-Line opcodes (`0x01`, `0x02`, `0x03`, `0x05`, `0x06`, `0x07`, `0x0D`):** Superseded by J2534 `0x04`, `0x08`/`0x10`, and `0x1D`.
- **Adapter maintenance / bootloader / OTP commands:** Firmware flashing (`0x80..0x82`, `0x8B`), `0x85` OTP write, `0x30` settings, and protected `.reloc` blocks in `smj2534.dll`.
