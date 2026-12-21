"""Adapter configuration builders (``0x50``, ``0x51``, ``0x52``) for Scanmatik 2 Pro.

Covers pin multiplexing, Vprog/Vgnd switches, PWM0/PWM1 outputs, SUART/K-Line
configuration (including P1/P3/P4 timings and 6/14 remap), and CAN0/CAN1/CAN2
controller settings with hardware periodic TX slots and 59-byte acceptance /
ISO-TP Flow Control filters.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag

from nulz_sm2.errors import Sm2InvalidParameterError
from nulz_sm2.protocol import (
    CAN_ID_EFF_MASK,
    CAN_ID_EXT_FLAG,
    CAN_ID_SFF_MASK,
    MAX_PAYLOAD_SIZE,
    MAX_TIMING_MS,
    encode_wire_can_id,
)

# Vprog / Vgnd constants (J2534-compatible sentinels and hardware bounds)
VOLTAGE_OFF = 0xFFFFFFFF
SHORT_TO_GROUND = 0xFFFFFFFE
VPROG_MIN_MV = 5000
VPROG_MAX_MV = 24000
VPROG_ALLOWED_PINS = frozenset({0, 6, 8, 9, 11, 12, 13, 14})
VPROG_FORBIDDEN_MASK = 0x84BE
VGND_ALLOWED_PINS = frozenset({1, 9, 12, 15})
VGND_FORBIDDEN_MASK = 0x0031

# K-Line valid OBD pins and timing bounds
KLINE_ALLOWED_PINS = frozenset({1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
KLINE_MAX_BAUDRATE = 251_000
MAX_P4_MIN_MS = 1000
MAX_PWM_NS = 1_000_000_000

# Config block sizes
CONFIG_GLOBAL_PREFIX_SIZE = 0x78  # 120 bytes before CAN0 header in 0x50
CAN_HEADER_SIZE = 0xB8  # 184 bytes
CAN_FILTER_SIZE = 0x3B  # 59 bytes
CAN_MAX_FILTERS = 64
CAN_MAX_PERIODIC_SLOTS = 10
CAN_PERIODIC_SLOT_SIZE = 16


class GlobalFlags(IntFlag):
    """Bit flags in ``0x50`` offset 1 (``global_flags``)."""

    NONE = 0x00
    ASYNC_EVENTS = 0x02  # BT / Wi-Fi async event push (extra_caps & 0x04)
    CAN_6_14_TERMINATION = 0x04  # Force-enable 120-ohm termination on CAN pins 6/14
    SM3_INTERRUPT_MODE = 0x08  # SM3-only interrupt mode (rejected on SM2 / SM2 Pro USB)


class CanPinMux(IntEnum):
    """CAN transceiver pin multiplexer codes in ``CanBusHeader.pin_mux``."""

    NONE = 0
    PINS_6_14 = 1  # CAN0: OBD pin 6 (CAN-H) / pin 14 (CAN-L)
    PINS_3_11 = 2  # CAN1: OBD pin 3 (CAN-H) / pin 11 (CAN-L)
    PIN_1_SWCAN = 3  # CAN0: OBD pin 1 Single-Wire CAN
    PINS_13_12 = 5  # CAN1: OBD pin 13 (CAN-H) / pin 12 (CAN-L)
    PINS_12_13 = 6  # CAN1: OBD pin 12 (CAN-H) / pin 13 (CAN-L)


CAN_PIN_PAIR_MAP: dict[tuple[int, int], tuple[int, CanPinMux]] = {
    (6, 14): (0, CanPinMux.PINS_6_14),
    (1, 0): (0, CanPinMux.PIN_1_SWCAN),
    (3, 11): (1, CanPinMux.PINS_3_11),
    (13, 12): (1, CanPinMux.PINS_13_12),
    (12, 13): (1, CanPinMux.PINS_12_13),
}


class CanFilterType(IntEnum):
    """Filter entry type in ``CanFilter.filter_type``."""

    PASS = 0
    BLOCK = 1
    FLOW_CONTROL = 2


class IsoTpFilterFlags(IntFlag):
    """Bit flags in ``CanFilter.iso_flags`` for ``filter_type == FLOW_CONTROL``."""

    NONE = 0x0000
    OVERRIDE_TX_BS = 0x0001
    OVERRIDE_TX_STMIN = 0x0002
    OVERRIDE_RX_BS = 0x0004
    OVERRIDE_RX_STMIN = 0x0008
    EXTENDED_ADDR = 0x0020
    FRAME_PAD = 0x0040
    ALT_MODE = 0x0080
    ENABLE_HW_FC = 0x0800


class SuartMode(IntEnum):
    """SUART controller operating mode in ``SuartConfig.mode``."""

    SCI_GM_UART = 1
    ALT = 2
    ISO_KLINE = 3


class SuartFlags(IntFlag):
    """SUART configuration flags in ``SuartConfig.flags``."""

    NONE = 0x0000
    REMAP_6_14_TO_CAN = 0x0003
    ODD_PARITY = 0x0010
    EVEN_PARITY = 0x0020


_CAN_FILTER_STRUCT = struct.Struct("<IIBBBBIIIIIBBBIIIIIBBBB")
_CAN_PERIODIC_STRUCT = struct.Struct("<HBBI8s")
_CAN_HEADER_FIXED_STRUCT = struct.Struct("<BBBBIIBBHHH4s")
_SUART_CONFIG_STRUCT = struct.Struct("<BIBBBBHHHBHHHH3s")
_PWM_CONFIG_STRUCT = struct.Struct("<BBIII")

if _CAN_FILTER_STRUCT.size != CAN_FILTER_SIZE:
    raise RuntimeError("CAN filter struct size mismatch")
if _CAN_PERIODIC_STRUCT.size != CAN_PERIODIC_SLOT_SIZE:
    raise RuntimeError("CAN periodic struct size mismatch")
if _CAN_HEADER_FIXED_STRUCT.size != 0x18:
    raise RuntimeError("CAN header fixed struct size mismatch")
if _SUART_CONFIG_STRUCT.size != 0x1B:
    raise RuntimeError("SUART config struct size mismatch")
if _PWM_CONFIG_STRUCT.size != 14:
    raise RuntimeError("PWM config struct size mismatch")


def resolve_can_pin_mux(
    pins: tuple[int, int] | CanPinMux,
    *,
    bus_idx: int | None = None,
) -> tuple[int, CanPinMux]:
    """Resolve an OBD pin pair or ``CanPinMux`` enum to ``(bus_idx, CanPinMux)``."""
    if isinstance(pins, CanPinMux):
        default_bus = 0 if pins in (CanPinMux.PINS_6_14, CanPinMux.PIN_1_SWCAN) else 1
        resolved_bus = default_bus if bus_idx is None else int(bus_idx)
        if resolved_bus not in (0, 1, 2):
            raise Sm2InvalidParameterError(f"invalid CAN bus index {resolved_bus}")
        return resolved_bus, pins
    pair = (int(pins[0]), int(pins[1]))
    if pair not in CAN_PIN_PAIR_MAP:
        allowed = ", ".join(f"{p}" for p in sorted(CAN_PIN_PAIR_MAP))
        raise Sm2InvalidParameterError(
            f"unsupported SM2 Pro CAN pin pair {pair}; supported: {allowed}"
        )
    default_bus, mux = CAN_PIN_PAIR_MAP[pair]
    resolved_bus = default_bus if bus_idx is None else int(bus_idx)
    if resolved_bus not in (0, 1, 2):
        raise Sm2InvalidParameterError(f"invalid CAN bus index {resolved_bus}")
    return resolved_bus, mux


@dataclass
class VprogConfig:
    """Programming voltage / short-to-ground pin switch configuration."""

    vprog_mv: int = 0
    vprog_pin_mask: int = 0
    vgnd_pin_mask: int = 0

    def validate(self) -> None:
        if not (0 <= self.vprog_mv <= VPROG_MAX_MV):
            raise Sm2InvalidParameterError(
                f"vprog_mv {self.vprog_mv} out of range 0..{VPROG_MAX_MV}"
            )
        if not (0 <= self.vprog_pin_mask <= 0xFFFF):
            raise Sm2InvalidParameterError(
                f"vprog_pin_mask 0x{self.vprog_pin_mask:X} out of 16-bit range"
            )
        if not (0 <= self.vgnd_pin_mask <= 0xFFFF):
            raise Sm2InvalidParameterError(
                f"vgnd_pin_mask 0x{self.vgnd_pin_mask:X} out of 16-bit range"
            )
        if self.vprog_pin_mask & VPROG_FORBIDDEN_MASK:
            raise Sm2InvalidParameterError(
                f"vprog_pin_mask 0x{self.vprog_pin_mask:04X} sets unsupported pins "
                f"(allowed pins: {sorted(VPROG_ALLOWED_PINS)})"
            )
        if self.vprog_pin_mask and (self.vprog_pin_mask & (self.vprog_pin_mask - 1)) != 0:
            raise Sm2InvalidParameterError(
                f"only one Vprog pin may be enabled at a time (mask=0x{self.vprog_pin_mask:04X})"
            )
        if self.vprog_pin_mask and self.vprog_mv < VPROG_MIN_MV:
            raise Sm2InvalidParameterError(
                f"vprog_mv {self.vprog_mv} mV below minimum {VPROG_MIN_MV} mV when pin is enabled"
            )
        if self.vgnd_pin_mask & VGND_FORBIDDEN_MASK:
            raise Sm2InvalidParameterError(
                f"vgnd_pin_mask 0x{self.vgnd_pin_mask:04X} sets forbidden pins"
            )
        if self.vprog_pin_mask & self.vgnd_pin_mask:
            raise Sm2InvalidParameterError(
                f"pin conflict between vprog_pin_mask (0x{self.vprog_pin_mask:04X}) "
                f"and vgnd_pin_mask (0x{self.vgnd_pin_mask:04X})"
            )

    def _apply_off(self, pin: int, bit: int) -> None:
        if pin not in VPROG_ALLOWED_PINS and pin not in VGND_ALLOWED_PINS:
            raise Sm2InvalidParameterError(f"pin {pin} does not support Vprog or Vgnd")
        self.vprog_pin_mask &= ~bit
        self.vgnd_pin_mask &= ~bit
        if self.vprog_pin_mask == 0:
            self.vprog_mv = 0

    def _apply_short_to_ground(self, pin: int, bit: int) -> None:
        if pin not in VGND_ALLOWED_PINS:
            allowed = sorted(VGND_ALLOWED_PINS)
            raise Sm2InvalidParameterError(
                f"pin {pin} does not support SHORT_TO_GROUND (allowed: {allowed})"
            )
        if self.vprog_pin_mask & bit:
            raise Sm2InvalidParameterError(
                f"pin {pin} currently has Vprog active; turn it off first"
            )
        self.vgnd_pin_mask |= bit
        self.vprog_pin_mask &= ~bit
        if self.vprog_pin_mask == 0:
            self.vprog_mv = 0

    def _apply_voltage(self, pin: int, bit: int, voltage_mv: int) -> None:
        if pin not in VPROG_ALLOWED_PINS:
            raise Sm2InvalidParameterError(
                f"pin {pin} does not support Vprog (allowed: {sorted(VPROG_ALLOWED_PINS)})"
            )
        if not (VPROG_MIN_MV <= voltage_mv <= VPROG_MAX_MV):
            raise Sm2InvalidParameterError(
                f"Vprog voltage {voltage_mv} mV out of range {VPROG_MIN_MV}..{VPROG_MAX_MV} mV"
            )
        if self.vprog_pin_mask != 0 and (self.vprog_pin_mask & bit) == 0:
            raise Sm2InvalidParameterError(
                "Vprog is already active on another pin; turn it off before switching pins"
            )
        self.vgnd_pin_mask &= ~bit
        self.vprog_pin_mask = bit
        self.vprog_mv = int(voltage_mv)

    def apply_j2534(self, pin: int, voltage_mv: int) -> None:
        """Apply ``PassThruSetProgrammingVoltage(pin, voltage_mv)`` semantics."""
        if not (0 <= pin <= 15):
            raise Sm2InvalidParameterError(f"invalid OBD pin number {pin}")
        bit = 1 << pin
        if voltage_mv == VOLTAGE_OFF:
            self._apply_off(pin, bit)
        elif voltage_mv == SHORT_TO_GROUND:
            self._apply_short_to_ground(pin, bit)
        else:
            self._apply_voltage(pin, bit, voltage_mv)
        self.validate()


@dataclass
class PwmConfig:
    """PWM output block (14 bytes each for PWM0 and PWM1)."""

    enabled: bool = False
    push_pull: bool = False
    pin: int = 0
    period_ns: int = 0
    ontime_ns: int = 0
    extra_ns: int = 0

    def encode(self) -> bytes:
        flags = (1 if self.enabled else 0) | (2 if self.push_pull else 0)
        if self.enabled:
            if not (1 <= self.pin <= 15):
                raise Sm2InvalidParameterError(f"PWM pin {self.pin} out of range 1..15")
            for name, val in (
                ("period_ns", self.period_ns),
                ("ontime_ns", self.ontime_ns),
                ("extra_ns", self.extra_ns),
            ):
                if not (0 <= val <= MAX_PWM_NS):
                    raise Sm2InvalidParameterError(f"PWM {name}={val} exceeds {MAX_PWM_NS}")
        return _PWM_CONFIG_STRUCT.pack(
            flags, self.pin, self.period_ns, self.ontime_ns, self.extra_ns
        )


@dataclass
class SuartConfig:
    """SUART / K-Line configuration block (27 bytes in ``0x50``)."""

    enabled: bool = False
    baudrate: int = 10400
    tx_pin: int = 7
    rx_pin: int = 7
    l_pin: int = 15
    mode: SuartMode = SuartMode.ISO_KLINE
    p4_min_ms: int = 5
    p3_min_ms: int = 55
    p2_or_reserved_ms: int = 0
    data_bits: int = 8
    flags: SuartFlags = SuartFlags.NONE
    rx_timeout_ms: int = MAX_TIMING_MS
    w_timeout_ms: int = 300
    p1_max_ms: int = 20
    allow_p3_less_than_p1: bool = False

    def _validate_enabled(self) -> None:
        if not (1 <= self.baudrate <= KLINE_MAX_BAUDRATE):
            raise Sm2InvalidParameterError(
                f"SUART baudrate {self.baudrate} out of range 1..{KLINE_MAX_BAUDRATE}"
            )
        if self.mode not in (SuartMode.SCI_GM_UART, SuartMode.ALT, SuartMode.ISO_KLINE):
            raise Sm2InvalidParameterError(f"invalid SUART mode {self.mode}")
        if self.data_bits not in (7, 8):
            raise Sm2InvalidParameterError(
                f"invalid SUART data_bits {self.data_bits}; expected 7 or 8"
            )
        if not (0 <= self.p4_min_ms <= MAX_P4_MIN_MS):
            raise Sm2InvalidParameterError(f"p4_min_ms {self.p4_min_ms} exceeds {MAX_P4_MIN_MS}")
        for name, val in (
            ("p3_min_ms", self.p3_min_ms),
            ("p2_or_reserved_ms", self.p2_or_reserved_ms),
            ("rx_timeout_ms", self.rx_timeout_ms),
            ("w_timeout_ms", self.w_timeout_ms),
            ("p1_max_ms", self.p1_max_ms),
        ):
            if not (0 <= val <= MAX_TIMING_MS):
                raise Sm2InvalidParameterError(f"{name} {val} out of range 0..{MAX_TIMING_MS}")
        self._validate_pins()

    def _validate_pins(self) -> None:
        mode_bits = int(self.flags) & 0x07
        if mode_bits in (2, 4):
            if self.tx_pin != 0 or self.rx_pin != 0 or self.l_pin != 0:
                raise Sm2InvalidParameterError("SUART pins must be 0 for flags mode bits 2 or 4")
            return
        if (
            self.tx_pin not in KLINE_ALLOWED_PINS
            or self.rx_pin not in KLINE_ALLOWED_PINS
            or (self.l_pin != 0 and self.l_pin not in KLINE_ALLOWED_PINS)
        ):
            raise Sm2InvalidParameterError(
                f"invalid SUART pins tx={self.tx_pin} rx={self.rx_pin} l={self.l_pin} "
                f"(allowed: {sorted(KLINE_ALLOWED_PINS)})"
            )

    def encode(self) -> bytes:
        if not self.enabled:
            return b"\x00" * _SUART_CONFIG_STRUCT.size
        self._validate_enabled()

        effective_p3 = self.p3_min_ms
        if not self.allow_p3_less_than_p1 and effective_p3 < self.p1_max_ms:
            effective_p3 = self.p1_max_ms

        return _SUART_CONFIG_STRUCT.pack(
            1,
            self.baudrate,
            self.tx_pin,
            self.rx_pin,
            self.l_pin,
            int(self.mode),
            self.p4_min_ms,
            effective_p3,
            self.p2_or_reserved_ms,
            self.data_bits,
            int(self.flags) & 0xFFFF,
            self.rx_timeout_ms,
            self.w_timeout_ms,
            self.p1_max_ms,
            b"\x00\x00\x00",
        )


@dataclass(frozen=True)
class CanPeriodicMessage:
    """One 16-byte hardware periodic CAN TX slot in ``CanBusHeader``."""

    interval_ms: int
    arbitration_id: int
    data: bytes
    is_extended_id: bool = False
    flags: int = 0

    def encode(self) -> bytes:
        if len(self.data) > 8:
            raise Sm2InvalidParameterError(
                f"periodic CAN message length {len(self.data)} exceeds 8"
            )
        if not (0 <= self.interval_ms <= 0xFFFF):
            raise Sm2InvalidParameterError(f"periodic interval_ms {self.interval_ms} out of range")
        wire_id = encode_wire_can_id(self.arbitration_id, is_extended_id=self.is_extended_id)
        padded = bytes(self.data).ljust(8, b"\x00")
        return _CAN_PERIODIC_STRUCT.pack(
            self.interval_ms, self.flags & 0xFF, len(self.data), wire_id, padded
        )


@dataclass(frozen=True)
class CanFilter:
    """One 59-byte (``0x3B``) CAN hardware filter / ISO-TP Flow Control entry."""

    filter_type: CanFilterType
    mask_id: int
    pattern_id: int
    is_extended_id: bool = False
    mask_ext_addr: int = 0
    pattern_ext_addr: int = 0
    flow_control_id: int = 0
    flow_control_ext_addr: int = 0
    iso_flags: IsoTpFilterFlags = IsoTpFilterFlags.NONE
    n_as_us: int = 1_000_000
    n_bs_us: int = 1_000_000
    n_br_us: int = 0
    n_ar_us: int = 1_000_000
    n_cr_us: int = 1_000_000
    n_cs_us: int = 0
    tx_bs_override: int | None = None
    tx_stmin_override: int | None = None
    rx_bs: int | None = None
    rx_stmin: int | None = None
    pad_byte: int = 0x00
    max_rx_pdu_size: int = 0x0FFF
    wft_max: int = 0

    @classmethod
    def pass_all(cls, *, is_extended_id: bool = False) -> CanFilter:
        return cls(
            filter_type=CanFilterType.PASS,
            mask_id=0,
            pattern_id=0,
            is_extended_id=is_extended_id,
        )

    @classmethod
    def flow_control(  # noqa: PLR0913
        cls,
        *,
        rx_id: int,
        tx_id: int,
        is_extended_id: bool = False,
        rx_mask: int | None = None,
        pad_frame: bool = True,
        pad_byte: int = 0x00,
        rx_bs: int = 0,
        rx_stmin: int = 0,
        tx_bs_override: int | None = None,
        tx_stmin_override: int | None = None,
        ext_addr: tuple[int, int] | None = None,
        n_bs_ms: int = 1000,
        n_cr_ms: int = 1000,
        n_br_ms: int = 0,
        n_cs_ms: int = 0,
        wft_max: int = 0,
        max_rx_pdu_size: int = 0x0FFF,
    ) -> CanFilter:
        mask = (
            rx_mask
            if rx_mask is not None
            else (CAN_ID_EFF_MASK if is_extended_id else CAN_ID_SFF_MASK)
        )
        flags = IsoTpFilterFlags.ENABLE_HW_FC
        if pad_frame:
            flags |= IsoTpFilterFlags.FRAME_PAD
        mask_ea = 0
        pat_ea = 0
        fc_ea = 0
        if ext_addr is not None:
            flags |= IsoTpFilterFlags.EXTENDED_ADDR
            mask_ea = 0xFF
            pat_ea = ext_addr[0] & 0xFF
            fc_ea = ext_addr[1] & 0xFF
        if n_bs_ms < 1 or n_cr_ms < 1 or n_br_ms < 0 or n_cs_ms < 0:
            raise Sm2InvalidParameterError(
                f"invalid ISO-TP timing ms: n_bs={n_bs_ms}, n_cr={n_cr_ms}, "
                f"n_br={n_br_ms}, n_cs={n_cs_ms}"
            )
        return cls(
            filter_type=CanFilterType.FLOW_CONTROL,
            mask_id=mask,
            pattern_id=rx_id,
            is_extended_id=is_extended_id,
            mask_ext_addr=mask_ea,
            pattern_ext_addr=pat_ea,
            flow_control_id=tx_id,
            flow_control_ext_addr=fc_ea,
            iso_flags=flags,
            n_as_us=1_000_000,
            n_bs_us=int(n_bs_ms) * 1000,
            n_br_us=int(n_br_ms) * 1000,
            n_ar_us=1_000_000,
            n_cr_us=int(n_cr_ms) * 1000,
            n_cs_us=int(n_cs_ms) * 1000,
            tx_bs_override=tx_bs_override,
            tx_stmin_override=tx_stmin_override,
            rx_bs=rx_bs,
            rx_stmin=rx_stmin,
            pad_byte=pad_byte & 0xFF,
            max_rx_pdu_size=max_rx_pdu_size,
            wft_max=wft_max,
        )

    def encode(self) -> bytes:
        wire_mask = (
            encode_wire_can_id(self.mask_id, is_extended_id=self.is_extended_id) | CAN_ID_EXT_FLAG
        )
        wire_pattern = encode_wire_can_id(self.pattern_id, is_extended_id=self.is_extended_id)
        if self.filter_type != CanFilterType.FLOW_CONTROL:
            return _CAN_FILTER_STRUCT.pack(
                wire_mask,
                wire_pattern,
                self.mask_ext_addr & 0xFF,
                self.pattern_ext_addr & 0xFF,
                int(self.filter_type),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )

        wire_fc = encode_wire_can_id(self.flow_control_id, is_extended_id=self.is_extended_id)
        flags = int(self.iso_flags) | int(IsoTpFilterFlags.ENABLE_HW_FC)
        tx_bs_val = 0
        if self.tx_bs_override is not None:
            flags |= int(IsoTpFilterFlags.OVERRIDE_TX_BS)
            tx_bs_val = self.tx_bs_override & 0xFF
        tx_stmin_val = 0
        if self.tx_stmin_override is not None:
            flags |= int(IsoTpFilterFlags.OVERRIDE_TX_STMIN)
            tx_stmin_val = self.tx_stmin_override & 0xFF
        rx_bs_val = 0
        if self.rx_bs is not None:
            flags |= int(IsoTpFilterFlags.OVERRIDE_RX_BS)
            rx_bs_val = self.rx_bs & 0xFF
        rx_stmin_val = 0
        if self.rx_stmin is not None:
            flags |= int(IsoTpFilterFlags.OVERRIDE_RX_STMIN)
            rx_stmin_val = self.rx_stmin & 0xFF
        for name, val in (
            ("n_as_us", self.n_as_us),
            ("n_bs_us", self.n_bs_us),
            ("n_cs_us", self.n_cs_us),
            ("n_ar_us", self.n_ar_us),
            ("n_cr_us", self.n_cr_us),
            ("n_br_us", self.n_br_us),
            ("max_rx_pdu_size", self.max_rx_pdu_size),
        ):
            if not (0 <= val <= 0xFFFFFFFF):
                raise Sm2InvalidParameterError(f"CanFilter {name}={val} out of uint32 range")
        wft_timeout = max(self.n_ar_us // 3, 1000)

        # Exact byte layout verified from smj2534.dll FUN_10037e10 and physical SM2 Pro silicon:
        # TX block: +0x14=N_As, +0x18=N_Bs, +0x1C=N_Cs (inter-CF TX delay, default 0, param 0x30),
        # +0x20=tx_bs, +0x21=tx_stmin; +0x22=0xFF;
        # RX block: +0x23=N_Ar, +0x27=N_Cr, +0x2B=N_Br (FC TX delay, default 0, param 0x2A),
        # +0x2F=wft_timeout, +0x33=max_rx_pdu, +0x37=wft_max, +0x38=rx_bs,
        # +0x39=rx_stmin, +0x3A=pad_byte (ISO15765_PAD_VALUE).
        return _CAN_FILTER_STRUCT.pack(
            wire_mask,
            wire_pattern,
            self.mask_ext_addr & 0xFF,
            self.pattern_ext_addr & 0xFF,
            int(CanFilterType.FLOW_CONTROL),
            self.flow_control_ext_addr & 0xFF,
            wire_fc,
            flags,
            self.n_as_us,
            self.n_bs_us,
            self.n_cs_us,
            tx_bs_val,
            tx_stmin_val,
            0xFF,
            self.n_ar_us,
            self.n_cr_us,
            self.n_br_us,
            wft_timeout,
            self.max_rx_pdu_size,
            self.wft_max & 0xFF,
            rx_bs_val,
            rx_stmin_val,
            self.pad_byte & 0xFF,
        )


@dataclass
class CanBusConfig:
    """Configuration for one CAN controller (CAN0, CAN1, or CAN2)."""

    enabled: bool = False
    mode: int = 2  # 2 = J2534 CAN shuttle (0x1C); 0 = legacy (0x0A/0x0B)
    pin_mux: CanPinMux = CanPinMux.PINS_6_14
    listen_only: bool = False
    bitrate: int = 500_000
    fd_data_bitrate: int = 0
    tx_timeout_param: int = 10
    rx_timeout_param: int = 10
    extra_timeout_param: int = 0
    periodic_messages: list[CanPeriodicMessage] = field(default_factory=list)
    filters: list[CanFilter] = field(default_factory=list)

    def _validate_enabled(self) -> None:
        if not (10_000 <= self.bitrate <= 4_000_000):
            raise Sm2InvalidParameterError(
                f"CAN bitrate {self.bitrate} out of range 10000..4000000"
            )
        if self.fd_data_bitrate != 0 and self.fd_data_bitrate < self.bitrate:
            raise Sm2InvalidParameterError(
                f"CAN-FD data bitrate {self.fd_data_bitrate} < arbitration bitrate {self.bitrate}"
            )
        if not (0 <= int(self.pin_mux) <= 8):
            raise Sm2InvalidParameterError(f"invalid CAN pin_mux {self.pin_mux}")
        if len(self.periodic_messages) > CAN_MAX_PERIODIC_SLOTS:
            n_periodic = len(self.periodic_messages)
            raise Sm2InvalidParameterError(
                f"too many periodic messages: {n_periodic} > {CAN_MAX_PERIODIC_SLOTS}"
            )
        if len(self.filters) > CAN_MAX_FILTERS:
            raise Sm2InvalidParameterError(
                f"too many CAN filters: {len(self.filters)} > {CAN_MAX_FILTERS}"
            )
        for name, val in (
            ("tx_timeout_param", self.tx_timeout_param),
            ("rx_timeout_param", self.rx_timeout_param),
            ("extra_timeout_param", self.extra_timeout_param),
        ):
            if not (0 <= val <= MAX_TIMING_MS):
                raise Sm2InvalidParameterError(f"{name}={val} exceeds {MAX_TIMING_MS}")

    def encode(self) -> bytes:
        if not self.enabled:
            return b"\x00" * CAN_HEADER_SIZE
        self._validate_enabled()

        flags = 1 if self.listen_only else 0
        header = _CAN_HEADER_FIXED_STRUCT.pack(
            1,
            self.mode & 0xFF,
            int(self.pin_mux) & 0xFF,
            flags,
            self.bitrate,
            self.fd_data_bitrate,
            len(self.filters),
            0,
            self.tx_timeout_param,
            self.rx_timeout_param,
            self.extra_timeout_param,
            b"\x00\x00\x00\x00",
        )
        periodic_buf = bytearray()
        for msg in self.periodic_messages:
            periodic_buf.extend(msg.encode())
        remaining_slots = CAN_MAX_PERIODIC_SLOTS - len(self.periodic_messages)
        periodic_buf.extend(b"\x00" * (remaining_slots * CAN_PERIODIC_SLOT_SIZE))

        filter_buf = bytearray()
        for flt in self.filters:
            filter_buf.extend(flt.encode())

        return header + bytes(periodic_buf) + bytes(filter_buf)


@dataclass
class AdapterConfig:
    """Full adapter configuration committed via ``0x50``, ``0x51``, and ``0x52``."""

    global_mode: int = 0
    global_flags: int = 0
    kline_pullup_mode: int = 0
    aux_pin0: int = 0
    aux_pin1: int = 0
    vprog: VprogConfig = field(default_factory=VprogConfig)
    suart: SuartConfig = field(default_factory=SuartConfig)
    j1850_raw: bytes = b"\x00" * 45
    pwm0: PwmConfig = field(default_factory=PwmConfig)
    pwm1: PwmConfig = field(default_factory=PwmConfig)
    tail_flags: tuple[int, int] = (0, 0)
    can0: CanBusConfig = field(default_factory=lambda: CanBusConfig(pin_mux=CanPinMux.PINS_6_14))
    can1: CanBusConfig = field(default_factory=lambda: CanBusConfig(pin_mux=CanPinMux.PINS_3_11))
    can2: CanBusConfig = field(default_factory=lambda: CanBusConfig(pin_mux=CanPinMux.NONE))

    def can_bus(self, bus_idx: int) -> CanBusConfig:
        if bus_idx == 0:
            return self.can0
        if bus_idx == 1:
            return self.can1
        if bus_idx == 2:
            return self.can2
        raise Sm2InvalidParameterError(f"invalid CAN bus index {bus_idx}; expected 0, 1, or 2")


def encode_config_packets(cfg: AdapterConfig) -> tuple[bytes, bytes, bytes]:
    """Encode ``AdapterConfig`` into the three wire payloads for ``0x50``, ``0x51``, ``0x52``."""
    if not (0 <= cfg.global_mode <= 2):
        raise Sm2InvalidParameterError(f"global_mode {cfg.global_mode} out of range 0..2")
    if not (0 <= cfg.kline_pullup_mode <= 3):
        raise Sm2InvalidParameterError(
            f"kline_pullup_mode {cfg.kline_pullup_mode} out of range 0..3"
        )
    if not (0 <= cfg.aux_pin0 <= 18) or not (0 <= cfg.aux_pin1 <= 18):
        raise Sm2InvalidParameterError("aux pins must be in 0..18")
    if len(cfg.j1850_raw) != 45:
        raise Sm2InvalidParameterError(f"j1850_raw must be 45 bytes, got {len(cfg.j1850_raw)}")

    cfg.vprog.validate()

    prefix = bytearray()
    prefix.extend(
        struct.pack(
            "<BBBIBBHHHH",
            cfg.global_mode,
            cfg.global_flags & 0xFF,
            cfg.kline_pullup_mode,
            0,
            cfg.aux_pin0,
            cfg.aux_pin1,
            cfg.vprog.vprog_mv,
            cfg.vprog.vprog_pin_mask,
            cfg.vprog.vgnd_pin_mask,
            0,
        )
    )
    prefix.extend(cfg.suart.encode())
    prefix.extend(cfg.j1850_raw)
    prefix.extend(cfg.pwm0.encode())
    prefix.extend(cfg.pwm1.encode())
    prefix.extend(struct.pack("<HB", cfg.tail_flags[0] & 0xFFFF, cfg.tail_flags[1] & 0xFF))

    pkt_50 = bytes(prefix) + cfg.can0.encode()
    pkt_51 = cfg.can1.encode()
    pkt_52 = cfg.can2.encode()
    for op, pkt in ((0x50, pkt_50), (0x51, pkt_51), (0x52, pkt_52)):
        if len(pkt) > MAX_PAYLOAD_SIZE:
            raise Sm2InvalidParameterError(
                f"0x{op:02X} config payload length {len(pkt)} exceeds maximum {MAX_PAYLOAD_SIZE}"
            )
    return pkt_50, pkt_51, pkt_52
