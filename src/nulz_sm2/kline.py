"""K-Line / SUART wire codecs (ISO 9141 / ISO 14230) for Scanmatik 2 Pro."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from nulz_sm2.errors import Sm2InvalidParameterError, Sm2ProtocolError
from nulz_sm2.protocol import (
    FIFO_STATUS_SIZE,
    MAX_PAYLOAD_SIZE,
    MAX_TIMING_MS,
    FifoStatus,
    FiveBaudFlags,
    Opcode,
    SuartWordFlag,
    decode_fifo_status,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

_FIVE_BAUD_REQ_STRUCT = struct.Struct("<IBBBHHHHHH")
SUART_MAX_SHUTTLE_TX_WORDS = (MAX_PAYLOAD_SIZE - 4) // 2


def kline_checksum(data: bytes) -> int:
    """Compute ISO 9141 / ISO 14230 8-bit modular sum checksum."""
    return sum(data) & 0xFF


def append_kline_checksum(data: bytes) -> bytes:
    """Append the 1-byte ISO 9141 / ISO 14230 checksum."""
    raw = bytes(data)
    return raw + bytes((kline_checksum(raw),))


def verify_and_strip_kline_checksum(frame: bytes) -> bytes:
    """Verify and strip the trailing 1-byte ISO 9141 / ISO 14230 checksum."""
    raw = bytes(frame)
    if len(raw) < 2:
        raise Sm2ProtocolError(f"K-Line frame too short for checksum: {len(raw)} bytes")
    expected = kline_checksum(raw[:-1])
    if raw[-1] != expected:
        raise Sm2ProtocolError(
            f"K-Line checksum mismatch: got 0x{raw[-1]:02X}, expected 0x{expected:02X}"
        )
    return raw[:-1]


def encode_suart_tx_words(data: bytes) -> list[int]:
    """Encode raw K-Line bytes into 16-bit SUART TX words (``0x8000 | byte``)."""
    return [int(SuartWordFlag.DATA_BYTE) | b for b in bytes(data)]


def encode_suart_shuttle_request(
    tx_words: Sequence[int] = (),
    *,
    max_rx_words: int = 512,
    flags: int = 0,
) -> bytes:
    """Encode the payload of ``0x1D`` (``SUART_SHUTTLE``)."""
    if len(tx_words) > SUART_MAX_SHUTTLE_TX_WORDS:
        raise Sm2InvalidParameterError(
            f"SUART TX word count {len(tx_words)} exceeds maximum {SUART_MAX_SHUTTLE_TX_WORDS}"
        )
    max_rx = max(0, min(0xFFFF, int(max_rx_words)))
    header = struct.pack("<BBH", flags & 0xFF, 0, max_rx)
    if not tx_words:
        return header
    return header + struct.pack(f"<{len(tx_words)}H", *(int(w) & 0xFFFF for w in tx_words))


def decode_suart_shuttle_response(payload: bytes) -> tuple[FifoStatus, list[int]]:
    """Decode the reply payload of ``0x1D`` into ``(fifo_status, rx_words)``."""
    status = decode_fifo_status(payload, 0)
    rem = len(payload) - FIFO_STATUS_SIZE
    count = rem // 2
    if not count:
        return status, []
    words = [int(w) for w in struct.unpack_from(f"<{count}H", payload, FIFO_STATUS_SIZE)]
    return status, words


def extract_suart_messages(words: Iterable[int]) -> tuple[list[bytes], bytearray]:
    """Split a stream of 16-bit SUART RX words into complete frames using ``0x1000`` gaps."""
    messages: list[bytes] = []
    current = bytearray()
    for word in words:
        w = int(word) & 0xFFFF
        if w & SuartWordFlag.DATA_BYTE:
            current.append(w & 0xFF)
        elif (w & SuartWordFlag.INTER_MSG_GAP) and current:
            messages.append(bytes(current))
            current.clear()
    return messages, current


@dataclass(frozen=True)
class FiveBaudTimings:
    """W1..W5 timing parameters in milliseconds for ``0x04`` (``FIVE_BAUD_INIT``)."""

    w1_max_ms: int = 300
    w2_max_ms: int = 500
    w3_max_ms: int = 300
    w4_max_ms: int = 300
    w4_min_ms: int = 35
    w5_ms: int = 50


@dataclass(frozen=True)
class FiveBaudResult:
    """Result of ``0x04`` (``FIVE_BAUD_INIT``)."""

    kb1: int
    kb2: int
    detected_baudrate: int
    extra_bytes: bytes = b""

    @property
    def keywords(self) -> bytes:
        return bytes((self.kb1, self.kb2))


def encode_five_baud_init_request(
    target_address: int,
    *,
    flags: FiveBaudFlags = FiveBaudFlags.NONE,
    bit_count: int = 8,
    extra_rx_bytes: int = 1,
    timings: FiveBaudTimings | None = None,
) -> bytes:
    """Encode the 19-byte payload of ``0x04`` (``FIVE_BAUD_INIT``)."""
    t = timings or FiveBaudTimings()
    for name, val in (
        ("w1_max_ms", t.w1_max_ms),
        ("w2_max_ms", t.w2_max_ms),
        ("w3_max_ms", t.w3_max_ms),
        ("w4_max_ms", t.w4_max_ms),
        ("w4_min_ms", t.w4_min_ms),
        ("w5_ms", t.w5_ms),
    ):
        if not (0 <= val <= MAX_TIMING_MS):
            raise Sm2InvalidParameterError(f"5-baud timing {name}={val} exceeds {MAX_TIMING_MS} ms")
    if t.w5_ms * extra_rx_bytes > MAX_TIMING_MS:
        raise Sm2InvalidParameterError("w5_ms * extra_rx_bytes exceeds 6500 ms")
    return _FIVE_BAUD_REQ_STRUCT.pack(
        int(flags),
        target_address & 0xFF,
        bit_count & 0xFF,
        extra_rx_bytes & 0xFF,
        t.w1_max_ms,
        t.w2_max_ms,
        t.w3_max_ms,
        t.w4_max_ms,
        t.w4_min_ms,
        t.w5_ms,
    )


def decode_five_baud_init_response(payload: bytes) -> FiveBaudResult:
    """Decode the reply payload of ``0x04``."""
    if len(payload) < 7:
        raise Sm2ProtocolError(f"short 0x04 5-baud init reply: got {len(payload)} bytes")
    raw_baud, raw_kb1, raw_kb2, raw_extra = struct.unpack_from("<IBBB", payload, 0)
    extra_len = min(int(raw_extra), 64, max(0, len(payload) - 7))
    return FiveBaudResult(
        kb1=int(raw_kb1),
        kb2=int(raw_kb2),
        detected_baudrate=int(raw_baud),
        extra_bytes=bytes(payload[7 : 7 + extra_len]),
    )


@dataclass(frozen=True)
class FastInitTimings:
    """ISO 14230 Fast Init timing parameters in milliseconds for ``0x10``."""

    t_idle_ms: int = 300
    t_inil_ms: int = 25
    t_wup_ms: int = 50


def encode_fast_init_request(
    tx_msg: bytes,
    *,
    timings: FastInitTimings | None = None,
    max_rx_bytes: int = 0x1020,
    append_checksum: bool = True,
) -> tuple[int, bytes]:
    """Encode a K-Line Fast Init command returning ``(opcode, payload)``."""
    raw = bytes(tx_msg)
    if not raw:
        raise Sm2InvalidParameterError("FAST_INIT tx_msg must not be empty")
    wire_msg = append_kline_checksum(raw) if append_checksum else raw
    if len(wire_msg) > 0x108:
        raise Sm2InvalidParameterError(f"FAST_INIT tx_msg length {len(wire_msg)} exceeds 264 bytes")
    max_rx = max(0, min(0xFFFF, int(max_rx_bytes)))
    if timings is None:
        return int(Opcode.FAST_INIT), struct.pack("<H", max_rx) + wire_msg
    for name, val in (
        ("t_idle_ms", timings.t_idle_ms),
        ("t_inil_ms", timings.t_inil_ms),
        ("t_wup_ms", timings.t_wup_ms),
    ):
        if not (0 <= val <= MAX_TIMING_MS):
            raise Sm2InvalidParameterError(f"FAST_INIT {name}={val} exceeds {MAX_TIMING_MS} ms")
    return (
        int(Opcode.FAST_INIT_TIMED),
        struct.pack("<HHHH", timings.t_idle_ms, timings.t_inil_ms, timings.t_wup_ms, max_rx)
        + wire_msg,
    )
