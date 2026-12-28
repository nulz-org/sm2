"""Pure wire-protocol framing and packet codecs for Scanmatik 2 / 2 Pro.

Contains zero USB or OS dependencies so framing, header checksums, device info,
voltages, CAN/CAN-FD shuttles, async TLV events, synchronous ISO-TP (``0x0B``),
and K-Line / SUART codecs can be tested deterministically offline.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag
from typing import TYPE_CHECKING

from nulz_sm2.errors import Sm2InvalidParameterError, Sm2ProtocolError, Sm2TimeoutError

if TYPE_CHECKING:
    from collections.abc import Sequence

# USB identifiers
SM2_USB_VID = 0x20A2
SM2_USB_PID = 0x0001
SM3_USB_PID = 0x0002

# Framing limits
HEADER_SIZE = 4
HEADER_CHECKSUM_SEED = 0x55
MAX_PAYLOAD_SIZE = 0x100E  # 4110 bytes
DEFAULT_USB_CHUNK_SIZE = 64

# CAN wire ID flags
CAN_ID_EXT_FLAG = 0x80000000
# Bit 29 (0x20000000) is direction-dependent on the wire:
# - TX (0x1C request): J2534 SW_CAN_HV_TX (TxFlags bit 10)
# - RX (0x1C reply / 0xFE event): adapter-synthesized ISO-TP / periodic status event
CAN_ID_SW_CAN_HV_FLAG = 0x20000000
CAN_ID_STATUS_EVENT_FLAG = 0x20000000
CAN_ID_SFF_MASK = 0x000007FF
CAN_ID_EFF_MASK = 0x1FFFFFFF
CAN_MAX_SHUTTLE_TX_BLOCKS = (MAX_PAYLOAD_SIZE - 3) // 16  # 256 16-byte blocks per 0x1C

# CAN frame payload valid lengths for CAN-FD
CAN_FD_VALID_LENGTHS = frozenset({0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64})

MAX_TIMING_MS = 6500  # 0x1964
FIFO_STATUS_SIZE = 20


class Opcode(IntEnum):
    """SM2 / SM2 Pro wire command opcodes."""

    KWP_FAST_INIT_TIMED = 0x01
    KWP_FAST_INIT = 0x02
    KLINE_EXCHANGE_RAW = 0x03
    KLINE_FIVE_BAUD_INIT = 0x04
    KLINE_EXCHANGE_HDR = 0x05
    KLINE_EXCHANGE_ADDR = 0x06
    KLINE_EXCHANGE_SHORT = 0x07
    FAST_INIT = 0x08
    J1850_EXCHANGE = 0x09
    CAN_LEGACY_EXCHANGE = 0x0A
    ISOTP_EXCHANGE = 0x0B
    KLINE_EXCHANGE_EXT = 0x0D
    FAST_INIT_TIMED = 0x10
    KLINE_FIVE_BAUD_INIT_V2 = 0x13
    CAN_SHUTTLE = 0x1C
    SUART_SHUTTLE = 0x1D
    J1850_SHUTTLE = 0x1E
    READ_VOLTAGES = 0x20
    SET_CONFIG_0 = 0x50
    SET_CONFIG_1 = 0x51
    SET_CONFIG_2 = 0x52
    CLEAR_FIFO_V2 = 0x53
    GET_DEVICE_INFO = 0x83
    ECHO = 0x86
    INIT_APP = 0x88
    ASYNC_CONTINUE = 0xFC
    ASYNC_POLL = 0xFD
    ASYNC_EVENT = 0xFE


class AsyncEventType(IntEnum):
    """TLV event types embedded in ``0xFE`` async event packets."""

    CAN_RX = 0x00
    SUART_RX = 0x01
    J1850_RX = 0x02
    FIFO_STATUS = 0x13


class DeviceHardwareType(IntEnum):
    """Adapter hardware generation reported by ``0x83``."""

    SM2 = 1
    SM2_PRO = 2
    SM2_PRO_REV3 = 3
    SM3 = 5


class CanFrameFlags(IntFlag):
    """Frame flags byte in ``0x1C`` CAN shuttle records and periodic TX slots."""

    NONE = 0x00
    ISO15765_EXT_ADDR = 0x02
    FD_BRS = 0x20
    FD_FORMAT = 0x40
    FD_ESI = 0x80  # RX-only Error State Indicator


class CanStatusEventType(IntEnum):
    """Notification code in ``data[1]`` of RX status frames (``wire_id & 0x20000000``)."""

    ISOTP_TX_ERROR = 0x01
    ISOTP_TX_DONE = 0x02
    ISOTP_RX_ERROR = 0x03
    PERIODIC_TX_FIRED = 0x04


class SuartWordFlag(IntFlag):
    """Bit masks for 16-bit SUART words in ``0x1D`` shuttle packets."""

    LINE_STATUS = 0x0800
    INTER_MSG_GAP = 0x1000  # P1_MAX inter-message timeout (end of K-Line frame)
    FRAMING_ERROR = 0x2000
    RX_BREAK = 0x4000  # K-Line BREAK condition (J2534 RxStatus 0x0004)
    DATA_BYTE = 0x8000


class FifoClearMask(IntFlag):
    """Bitmask argument for ``0x53`` (``Clear_FifoV2``)."""

    SUART_TX = 0x0001
    SUART_RX = 0x0002
    J1850_TX = 0x0004
    J1850_RX = 0x0008
    CAN0_TX = 0x0010
    CAN0_RX = 0x0020
    CAN1_TX = 0x0040
    CAN1_RX = 0x0080
    CAN2_TX = 0x0100
    CAN2_RX = 0x0200
    ALL_CAN0 = CAN0_TX | CAN0_RX
    ALL_CAN1 = CAN1_TX | CAN1_RX
    ALL_CAN2 = CAN2_TX | CAN2_RX
    ALL_SUART = SUART_TX | SUART_RX
    ALL = 0x03FF


class FiveBaudFlags(IntFlag):
    """Flags field for ``0x04`` (``FIVE_BAUD_INIT``)."""

    NONE = 0x00
    ISO9141 = 0x01
    AUTO_BAUD = 0x02
    SKIP_INV_KB2_ACK = 0x04
    NO_SYNC_WAIT = 0x08


_HEADER_STRUCT = struct.Struct("<BHB")
_FIFO_STATUS_STRUCT = struct.Struct("<10H")
_VOLTAGES_STRUCT = struct.Struct("<HH")
_ISOTP_REQ_HEADER_STRUCT = struct.Struct("<BIBIBI")


# ---------------------------------------------------------------------------
# Wire framing
# ---------------------------------------------------------------------------


def compute_header_checksum(opcode_or_status: int, payload_len: int) -> int:
    """Compute the 8-bit header checksum: ``(b0 + b1 + b2 + 0x55) & 0xFF``."""
    b0 = int(opcode_or_status) & 0xFF
    b1 = int(payload_len) & 0xFF
    b2 = (int(payload_len) >> 8) & 0xFF
    return (b0 + b1 + b2 + HEADER_CHECKSUM_SEED) & 0xFF


def encode_packet(opcode: int, payload: bytes = b"") -> bytes:
    """Encode an SM2 wire frame: ``[opcode:1][len_le:2][hdr_sum:1][payload]``."""
    data = bytes(payload)
    length = len(data)
    if length > MAX_PAYLOAD_SIZE:
        raise Sm2InvalidParameterError(
            f"SM2 payload length {length} exceeds maximum {MAX_PAYLOAD_SIZE}"
        )
    op = int(opcode) & 0xFF
    chk = compute_header_checksum(op, length)
    return _HEADER_STRUCT.pack(op, length, chk) + data


def decode_packet_header(header: bytes) -> tuple[int, int]:
    """Validate a 4-byte SM2 header and return ``(opcode_or_status, payload_len)``."""
    if len(header) < HEADER_SIZE:
        raise Sm2ProtocolError(f"truncated SM2 header: got {len(header)} bytes, need {HEADER_SIZE}")
    raw_code, raw_length, raw_chk = _HEADER_STRUCT.unpack_from(header, 0)
    code = int(raw_code)
    length = int(raw_length)
    chk = int(raw_chk)
    expected = compute_header_checksum(code, length)
    if chk != expected:
        raise Sm2ProtocolError(
            f"SM2 header checksum mismatch: code=0x{code:02X} len={length} "
            f"got=0x{chk:02X} expected=0x{expected:02X}"
        )
    if length > MAX_PAYLOAD_SIZE:
        raise Sm2ProtocolError(
            f"SM2 packet payload length {length} exceeds maximum {MAX_PAYLOAD_SIZE}"
        )
    return code, length


# ---------------------------------------------------------------------------
# Device Info (0x83), Voltages (0x20), FIFO Status
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeviceInfo:
    """Parsed response from ``0x83`` (``GET_DEVICE_INFO``)."""

    serial_number: int
    fw_build: int
    boot_version: int
    app_version: int
    hw_type: DeviceHardwareType
    hw_flags: int
    cap_mask: int
    extra_caps: int
    raw_payload: bytes = b""

    @property
    def is_app_running(self) -> bool:
        return self.app_version != 0xFFFFFFFF

    @property
    def supports_async_events(self) -> bool:
        """Whether ``extra_caps`` bit 2 (``0x04``) enables ``0xFD`` / ``0xFC`` async polling.

        Note: over USB (``PID 0x0001``), SM2 and SM2 Pro report ``extra_caps == 0``;
        bit 2 is only set by Bluetooth / Wi-Fi transports in ``sm2lib.dll``.
        """
        return bool(self.extra_caps & 0x04)


def decode_device_info(payload: bytes) -> DeviceInfo:
    """Decode the variable-length reply payload of ``0x83``."""
    data = bytes(payload)
    n = len(data)
    serial = int(struct.unpack_from("<I", data, 0)[0]) if n >= 4 else 0
    fw_build = int(struct.unpack_from("<I", data, 4)[0]) if n >= 12 else 0
    boot_ver = int(struct.unpack_from("<I", data, 8)[0]) if n >= 12 else 0
    app_ver = int(struct.unpack_from("<I", data, 12)[0]) if n >= 16 else 0xFFFFFFFF
    hw_raw = data[16] if n >= 17 else 1
    if hw_raw == 0:
        hw_raw = 1
    hw_flags = data[17] if n >= 18 else 0
    try:
        hw_type = DeviceHardwareType(hw_raw)
    except ValueError as exc:
        raise Sm2ProtocolError(f"unsupported SM2 hardware type {hw_raw}") from exc

    if hw_type == DeviceHardwareType.SM2:
        cap_mask = 0xE001FFF3
        extra_caps = 0
    elif hw_type in (DeviceHardwareType.SM2_PRO, DeviceHardwareType.SM2_PRO_REV3):
        cap_mask = 0xFFE1FFFF
        extra_caps = 0
    else:
        cap_mask = 0xFFE1FFFF
        extra_caps = 3

    return DeviceInfo(
        serial_number=serial,
        fw_build=fw_build,
        boot_version=boot_ver,
        app_version=app_ver,
        hw_type=hw_type,
        hw_flags=hw_flags,
        cap_mask=cap_mask,
        extra_caps=extra_caps,
        raw_payload=data,
    )


@dataclass(frozen=True)
class VoltageReading:
    """Measured voltages returned by ``0x20``."""

    vbatt_mv: int
    vprog_mv: int

    @property
    def vbatt_v(self) -> float:
        return self.vbatt_mv / 1000.0

    @property
    def vprog_v(self) -> float:
        return self.vprog_mv / 1000.0


def decode_voltage_reading(payload: bytes) -> VoltageReading:
    """Decode the 4-byte reply payload of ``0x20`` (``READ_VBATT`` / ``READ_PROG_VOLTAGE``)."""
    if len(payload) < _VOLTAGES_STRUCT.size:
        raise Sm2ProtocolError(
            f"short 0x20 voltage reply: got {len(payload)} bytes, need {_VOLTAGES_STRUCT.size}"
        )
    vbatt_mv, vprog_mv = _VOLTAGES_STRUCT.unpack_from(payload, 0)
    return VoltageReading(vbatt_mv=int(vbatt_mv), vprog_mv=int(vprog_mv))


@dataclass(frozen=True)
class FifoStatus:
    """20-byte FIFO status block returned by ``0x52``, ``0x53``, ``0x1C``, ``0x1D``, ``0xFE``."""

    can0_tx_free: int = 0
    can0_rx_queued: int = 0
    can1_tx_free: int = 0
    can1_rx_queued: int = 0
    can2_tx_free: int = 0
    can2_rx_queued: int = 0
    suart_tx_free: int = 0
    suart_rx_queued: int = 0
    j1850_tx_free: int = 0
    j1850_rx_queued: int = 0

    def can_tx_free(self, bus_idx: int) -> int:
        return (self.can0_tx_free, self.can1_tx_free, self.can2_tx_free)[bus_idx]

    def can_rx_queued(self, bus_idx: int) -> int:
        return (self.can0_rx_queued, self.can1_rx_queued, self.can2_rx_queued)[bus_idx]


def decode_fifo_status(payload: bytes, offset: int = 0) -> FifoStatus:
    """Decode a 20-byte FIFO status block."""
    if len(payload) - offset < FIFO_STATUS_SIZE:
        raise Sm2ProtocolError(
            f"short FIFO status block: got {len(payload) - offset} bytes, need {FIFO_STATUS_SIZE}"
        )
    vals = tuple(int(v) for v in _FIFO_STATUS_STRUCT.unpack_from(payload, offset))
    return FifoStatus(*vals)


def encode_fifo_status(status: FifoStatus) -> bytes:
    """Encode a 20-byte FIFO status block (primarily for tests/simulators)."""
    return _FIFO_STATUS_STRUCT.pack(
        status.can0_tx_free,
        status.can0_rx_queued,
        status.can1_tx_free,
        status.can1_rx_queued,
        status.can2_tx_free,
        status.can2_rx_queued,
        status.suart_tx_free,
        status.suart_rx_queued,
        status.j1850_tx_free,
        status.j1850_rx_queued,
    )


# ---------------------------------------------------------------------------
# CAN frame encoding (0x1C shuttle and 0xFE async RX)
# ---------------------------------------------------------------------------


def encode_wire_can_id(
    arbitration_id: int,
    *,
    is_extended_id: bool = False,
    sw_can_hv_tx: bool = False,
) -> int:
    """Encode a CAN ID to the SM2 32-bit wire format."""
    if is_extended_id:
        if not (0 <= arbitration_id <= CAN_ID_EFF_MASK):
            raise Sm2InvalidParameterError(f"29-bit CAN ID out of range: 0x{arbitration_id:X}")
        wire = (arbitration_id & CAN_ID_EFF_MASK) | CAN_ID_EXT_FLAG
    else:
        if not (0 <= arbitration_id <= CAN_ID_SFF_MASK):
            raise Sm2InvalidParameterError(f"11-bit CAN ID out of range: 0x{arbitration_id:X}")
        wire = arbitration_id & CAN_ID_SFF_MASK
    if sw_can_hv_tx:
        wire |= CAN_ID_SW_CAN_HV_FLAG
    return wire


def decode_wire_can_id(wire_id: int) -> tuple[int, bool, bool]:
    """Decode an SM2 wire CAN ID into ``(arbitration_id, is_extended_id, sw_can_hv_tx)``."""
    is_ext = bool(wire_id & CAN_ID_EXT_FLAG)
    sw_can_hv = bool(wire_id & CAN_ID_SW_CAN_HV_FLAG)
    arb_id = wire_id & (CAN_ID_EFF_MASK if is_ext else CAN_ID_SFF_MASK)
    return arb_id, is_ext, sw_can_hv


def can_frame_block_count(data_len: int) -> int:
    """Return the number of 16-byte shuttle blocks occupied by a CAN frame of ``data_len`` bytes."""
    return ((int(data_len) + 7) >> 4) + 1


@dataclass(frozen=True)
class Sm2CanFrame:
    """One CAN or CAN-FD frame exchanged via ``0x1C`` or ``0xFE``."""

    arbitration_id: int
    data: bytes
    is_extended_id: bool = False
    sw_can_hv_tx: bool = False
    is_status_event: bool = False
    is_fd: bool = False
    bitrate_switch: bool = False
    error_state_indicator: bool = False
    ext_addr_flag: bool = False
    bus_idx: int = 0
    timestamp_s: float = 0.0
    monotonic_s: float | None = None

    @property
    def status_event_type(self) -> CanStatusEventType | None:
        """Return the adapter status event code for RX status frames, else ``None``."""
        if not self.is_status_event or len(self.data) < 2:
            return None
        try:
            return CanStatusEventType(self.data[1])
        except ValueError:
            return None

    def wire_flags(self) -> int:
        flags = 0
        if self.ext_addr_flag:
            flags |= CanFrameFlags.ISO15765_EXT_ADDR
        if self.is_fd:
            flags |= CanFrameFlags.FD_FORMAT
        if self.bitrate_switch:
            flags |= CanFrameFlags.FD_BRS
        if self.error_state_indicator:
            flags |= CanFrameFlags.FD_ESI
        return flags

    def validate(self) -> None:
        n = len(self.data)
        if self.is_fd:
            if n not in CAN_FD_VALID_LENGTHS:
                raise Sm2InvalidParameterError(f"invalid CAN-FD payload length: {n}")
        elif n > 8:
            raise Sm2InvalidParameterError(f"classic CAN payload length {n} exceeds 8 bytes")
        encode_wire_can_id(
            self.arbitration_id,
            is_extended_id=self.is_extended_id,
            sw_can_hv_tx=self.sw_can_hv_tx,
        )


def encode_can_frame_record(frame: Sm2CanFrame, *, include_bus_idx: bool = False) -> bytes:
    """Encode a single 16-byte-aligned CAN/CAN-FD shuttle record."""
    frame.validate()
    data = bytes(frame.data)
    dlc = len(data)
    blocks = can_frame_block_count(dlc)
    record_len = blocks * 16
    word0 = (dlc & 0xFF) | ((frame.wire_flags() & 0xFF) << 8)
    if include_bus_idx:
        word0 |= (frame.bus_idx & 0x03) << 16
    wire_id = encode_wire_can_id(
        frame.arbitration_id,
        is_extended_id=frame.is_extended_id,
        sw_can_hv_tx=frame.sw_can_hv_tx,
    )
    pad_len = record_len - 8 - dlc
    return struct.pack("<II", word0, wire_id) + data + (b"\x00" * pad_len)


def decode_can_frame_records(  # noqa: PLR0913
    buf: bytes,
    *,
    offset: int = 0,
    default_bus_idx: int = 0,
    read_bus_from_header: bool = False,
    timestamp_s: float = 0.0,
    monotonic_s: float | None = None,
) -> list[Sm2CanFrame]:
    """Decode zero or more 16-byte-aligned CAN/CAN-FD records from ``buf[offset:]``."""
    frames: list[Sm2CanFrame] = []
    pos = offset
    end = len(buf)
    while end - pos >= 16:
        word0, wire_id = struct.unpack_from("<II", buf, pos)
        dlc = int(word0) & 0xFF
        flags = (int(word0) >> 8) & 0xFF
        bus_idx = ((int(word0) >> 16) & 0x03) if read_bus_from_header else default_bus_idx
        if dlc > 64:
            raise Sm2ProtocolError(f"invalid CAN shuttle dlc {dlc}")
        record_len = can_frame_block_count(dlc) * 16
        if pos + record_len > end:
            raise Sm2ProtocolError(
                f"truncated CAN shuttle record: need {record_len} bytes at offset {pos}, "
                f"have {end - pos}"
            )
        arb_id, is_ext, is_status_ev = decode_wire_can_id(int(wire_id))
        frames.append(
            Sm2CanFrame(
                arbitration_id=arb_id,
                data=bytes(buf[pos + 8 : pos + 8 + dlc]),
                is_extended_id=is_ext,
                is_status_event=is_status_ev,
                is_fd=bool(flags & CanFrameFlags.FD_FORMAT),
                bitrate_switch=bool(flags & CanFrameFlags.FD_BRS),
                error_state_indicator=bool(flags & CanFrameFlags.FD_ESI),
                ext_addr_flag=bool(flags & CanFrameFlags.ISO15765_EXT_ADDR),
                bus_idx=bus_idx,
                timestamp_s=timestamp_s,
                monotonic_s=monotonic_s,
            )
        )
        pos += record_len
    return frames


def encode_can_shuttle_request(
    bus_idx: int,
    tx_frames: Sequence[Sm2CanFrame] = (),
    *,
    max_rx_frames: int = 0xFFFF,
) -> bytes:
    """Encode the payload of ``0x1C`` (``CAN_SHUTTLE``)."""
    if bus_idx not in (0, 1, 2):
        raise Sm2InvalidParameterError(f"invalid CAN bus index {bus_idx}; expected 0, 1, or 2")
    max_rx = max(0, min(0xFFFF, int(max_rx_frames)))
    out = bytearray(struct.pack("<BH", bus_idx, max_rx))
    for frame in tx_frames:
        out.extend(encode_can_frame_record(frame))
    if len(out) > MAX_PAYLOAD_SIZE:
        raise Sm2InvalidParameterError(
            f"CAN shuttle batch size {len(out)} exceeds maximum payload {MAX_PAYLOAD_SIZE}"
        )
    return bytes(out)


def decode_can_shuttle_response(
    payload: bytes,
    *,
    bus_idx: int = 0,
    timestamp_s: float = 0.0,
    monotonic_s: float | None = None,
) -> tuple[FifoStatus, list[Sm2CanFrame]]:
    """Decode the reply payload of ``0x1C`` into ``(fifo_status, rx_frames)``."""
    status = decode_fifo_status(payload, 0)
    frames = decode_can_frame_records(
        payload,
        offset=FIFO_STATUS_SIZE,
        default_bus_idx=bus_idx,
        read_bus_from_header=False,
        timestamp_s=timestamp_s,
        monotonic_s=monotonic_s,
    )
    return status, frames


# ---------------------------------------------------------------------------
# Async event packet (0xFE) TLV parser
# ---------------------------------------------------------------------------


@dataclass
class AsyncEvents:
    """Decoded TLV records from one ``0xFE`` async event packet."""

    can_frames: list[Sm2CanFrame] = field(default_factory=list)
    suart_words: list[int] = field(default_factory=list)
    j1850_frames: list[bytes] = field(default_factory=list)
    fifo_status: FifoStatus | None = None


def parse_async_events(
    payload: bytes,
    *,
    timestamp_s: float = 0.0,
    monotonic_s: float | None = None,
) -> AsyncEvents:
    """Parse TLV records embedded in an ``0xFE`` async event payload."""
    events = AsyncEvents()
    pos = 0
    end = len(payload)
    while end - pos >= 4:
        ev_type = payload[pos]
        ev_len = int(struct.unpack_from("<H", payload, pos + 2)[0])
        if pos + 4 + ev_len > end:
            break
        ev_data = payload[pos + 4 : pos + 4 + ev_len]
        if ev_type == AsyncEventType.CAN_RX:
            events.can_frames.extend(
                decode_can_frame_records(
                    ev_data,
                    offset=0,
                    read_bus_from_header=True,
                    timestamp_s=timestamp_s,
                    monotonic_s=monotonic_s,
                )
            )
        elif ev_type == AsyncEventType.SUART_RX:
            count = len(ev_data) // 2
            if count:
                events.suart_words.extend(
                    int(w) for w in struct.unpack_from(f"<{count}H", ev_data, 0)
                )
        elif ev_type == AsyncEventType.J1850_RX:
            for j_off in range(0, (len(ev_data) // 15) * 15, 15):
                events.j1850_frames.append(bytes(ev_data[j_off : j_off + 15]))
        elif ev_type == AsyncEventType.FIFO_STATUS:
            if len(ev_data) == FIFO_STATUS_SIZE:
                events.fifo_status = decode_fifo_status(ev_data, 0)
        else:
            break
        pos += 4 + ev_len
    return events


# ---------------------------------------------------------------------------
# Synchronous Hardware ISO-TP (0x0B)
# ---------------------------------------------------------------------------


def encode_isotp_exchange_request(  # noqa: PLR0913
    *,
    tx_id: int,
    rx_id: int,
    pdu: bytes,
    is_extended_id: bool = False,
    tx_ext_addr: int = 0,
    rx_ext_addr: int = 0,
    extended_addressing: bool = False,
    wait_for_response: bool = True,
) -> bytes:
    """Encode the payload of ``0x0B`` (synchronous on-chip ISO-TP exchange)."""
    data = bytes(pdu)
    if len(data) > 0x0FFF:
        raise Sm2InvalidParameterError(f"ISO-TP PDU length {len(data)} exceeds 4095 bytes")
    flags = 0
    if extended_addressing:
        flags |= 0x01
    if wait_for_response:
        flags |= 0x02
    wire_tx = encode_wire_can_id(tx_id, is_extended_id=is_extended_id)
    wire_rx = encode_wire_can_id(rx_id, is_extended_id=is_extended_id)
    return (
        _ISOTP_REQ_HEADER_STRUCT.pack(
            flags,
            wire_tx,
            tx_ext_addr & 0xFF,
            wire_rx,
            rx_ext_addr & 0xFF,
            wire_tx,
        )
        + data
    )


def decode_isotp_exchange_response(payload: bytes) -> tuple[int, bool, int, bytes]:
    """Decode the reply payload of ``0x0B`` into ``(rx_id, is_extended_id, rx_ext_addr, pdu)``."""
    if len(payload) < 6:
        raise Sm2TimeoutError(
            f"0x0B ISO-TP exchange received no response from ECU ({len(payload)} bytes)"
        )
    raw_rx, raw_ea = struct.unpack_from("<IB", payload, 0)
    rx_id, is_ext, _is_rtr = decode_wire_can_id(int(raw_rx))
    return rx_id, is_ext, int(raw_ea), bytes(payload[5:])
