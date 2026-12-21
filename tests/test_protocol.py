"""Unit tests for the SM2 Pro wire-protocol codec (framing, CRC/checksum, configs, codecs)."""

from __future__ import annotations

import struct

import pytest

from nulz_sm2.config import (
    CAN_FILTER_SIZE,
    CAN_HEADER_SIZE,
    CONFIG_GLOBAL_PREFIX_SIZE,
    SHORT_TO_GROUND,
    VOLTAGE_OFF,
    AdapterConfig,
    CanBusConfig,
    CanFilter,
    CanFilterType,
    CanPeriodicMessage,
    CanPinMux,
    GlobalFlags,
    IsoTpFilterFlags,
    PwmConfig,
    SuartConfig,
    SuartFlags,
    SuartMode,
    VprogConfig,
    encode_config_packets,
    resolve_can_pin_mux,
)
from nulz_sm2.errors import (
    Sm2InvalidParameterError,
    Sm2ProtocolError,
    Sm2StatusError,
    Sm2TimeoutError,
    SmStatus,
    raise_for_status,
)
from nulz_sm2.kline import (
    FastInitTimings,
    FiveBaudTimings,
    append_kline_checksum,
    decode_five_baud_init_response,
    encode_fast_init_request,
    encode_five_baud_init_request,
    encode_suart_shuttle_request,
    encode_suart_tx_words,
    extract_suart_messages,
    kline_checksum,
    verify_and_strip_kline_checksum,
)
from nulz_sm2.protocol import (
    CAN_ID_EXT_FLAG,
    CAN_ID_STATUS_EVENT_FLAG,
    MAX_PAYLOAD_SIZE,
    AsyncEventType,
    CanStatusEventType,
    DeviceHardwareType,
    FifoStatus,
    FiveBaudFlags,
    Opcode,
    Sm2CanFrame,
    can_frame_block_count,
    decode_can_frame_records,
    decode_can_shuttle_response,
    decode_device_info,
    decode_isotp_exchange_response,
    decode_packet_header,
    decode_voltage_reading,
    encode_can_frame_record,
    encode_can_shuttle_request,
    encode_fifo_status,
    encode_isotp_exchange_request,
    encode_packet,
    parse_async_events,
)


class TestFraming:
    def test_echo_ping_header_matches_sm2lib_bytes(self):
        # FUN_100076f0: opcode=0x86, len=4 -> checksum = (0x86 + 0x04 + 0x00 + 0x55) & 0xFF = 0xDF
        pkt = encode_packet(Opcode.ECHO, b"\x12\x34\x56\x78")
        assert pkt == bytes([0x86, 0x04, 0x00, 0xDF, 0x12, 0x34, 0x56, 0x78])
        op, length = decode_packet_header(pkt[:4])
        assert op == 0x86
        assert length == 4

    def test_async_control_packets_checksums(self):
        assert encode_packet(Opcode.ASYNC_CONTINUE) == bytes([0xFC, 0x00, 0x00, 0x51])
        assert encode_packet(Opcode.ASYNC_POLL) == bytes([0xFD, 0x00, 0x00, 0x52])

    def test_header_checksum_mismatch_rejected(self):
        bad = bytes([0x86, 0x04, 0x00, 0xDE])
        with pytest.raises(Sm2ProtocolError, match="checksum mismatch"):
            decode_packet_header(bad)

    def test_payload_size_limit_enforced(self):
        assert len(encode_packet(Opcode.ECHO, b"\x00" * MAX_PAYLOAD_SIZE)) == 4 + MAX_PAYLOAD_SIZE
        with pytest.raises(Sm2InvalidParameterError):
            encode_packet(Opcode.ECHO, b"\x00" * (MAX_PAYLOAD_SIZE + 1))

    def test_status_mapping(self):
        raise_for_status(SmStatus.SUCCESS)
        with pytest.raises(Sm2TimeoutError):
            raise_for_status(SmStatus.NO_RESPONSE, opcode=0x04)
        with pytest.raises(Sm2StatusError) as exc_info:
            raise_for_status(SmStatus.INVALID_PARAMETER, opcode=0x50)
        assert exc_info.value.status == SmStatus.INVALID_PARAMETER


class TestDeviceInfoAndVoltages:
    def test_decode_sm2_pro_device_info(self):
        payload = struct.pack("<IIIIBB", 0x00012345, 0x0002, 0x0100, 0x1070, 2, 0x05)
        info = decode_device_info(payload)
        assert info.serial_number == 0x00012345
        assert info.boot_version == 0x0100
        assert info.app_version == 0x1070
        assert info.hw_type == DeviceHardwareType.SM2_PRO
        assert info.cap_mask == 0xFFE1FFFF
        assert info.extra_caps == 0
        assert info.is_app_running
        assert not info.supports_async_events

    def test_decode_voltages_0x20(self):
        reading = decode_voltage_reading(struct.pack("<HH", 12650, 16020))
        assert reading.vbatt_mv == 12650
        assert reading.vprog_mv == 16020
        assert reading.vbatt_v == pytest.approx(12.65)
        assert reading.vprog_v == pytest.approx(16.02)


class TestConfigPackets0x50To0x52:
    def test_empty_config_exact_wire_lengths(self):
        cfg = AdapterConfig()
        p50, p51, p52 = encode_config_packets(cfg)
        assert len(p50) == CONFIG_GLOBAL_PREFIX_SIZE + CAN_HEADER_SIZE == 0x130
        assert len(p51) == CAN_HEADER_SIZE == 0xB8
        assert len(p52) == CAN_HEADER_SIZE == 0xB8

    def test_vprog_and_vgnd_wire_offsets_and_rules(self):
        vprog = VprogConfig()
        vprog.apply_j2534(pin=0, voltage_mv=16000)
        assert vprog.vprog_mv == 16000
        assert vprog.vprog_pin_mask == (1 << 0)
        assert vprog.vgnd_pin_mask == 0

        # Cannot activate Vprog on second pin while pin 0 is active
        with pytest.raises(Sm2InvalidParameterError):
            vprog.apply_j2534(pin=12, voltage_mv=12000)

        # Can simultaneously short pin 9 to ground
        vprog.apply_j2534(pin=9, voltage_mv=SHORT_TO_GROUND)
        assert vprog.vgnd_pin_mask == (1 << 9)

        cfg = AdapterConfig(vprog=vprog)
        p50, _, _ = encode_config_packets(cfg)
        mv, vmask, gmask = struct.unpack_from("<HHH", p50, 0x09)
        assert mv == 16000
        assert vmask == 0x0001
        assert gmask == (1 << 9)

        # Turn off pin 0 -> vprog_mv resets to 0 while pin 9 GND stays set
        vprog.apply_j2534(pin=0, voltage_mv=VOLTAGE_OFF)
        assert vprog.vprog_mv == 0
        assert vprog.vprog_pin_mask == 0
        assert vprog.vgnd_pin_mask == (1 << 9)

        # Invalid pin / out-of-range voltage rejected
        with pytest.raises(Sm2InvalidParameterError):
            vprog.apply_j2534(pin=7, voltage_mv=12000)
        with pytest.raises(Sm2InvalidParameterError):
            vprog.apply_j2534(pin=0, voltage_mv=4500)
        with pytest.raises(Sm2InvalidParameterError):
            vprog.apply_j2534(pin=0, voltage_mv=25000)
        with pytest.raises(Sm2InvalidParameterError):
            vprog.apply_j2534(pin=6, voltage_mv=SHORT_TO_GROUND)

    def test_pin_mux_and_can_filters_0x50_0x51(self):
        assert resolve_can_pin_mux((6, 14)) == (0, CanPinMux.PINS_6_14)
        assert resolve_can_pin_mux((3, 11)) == (1, CanPinMux.PINS_3_11)
        assert resolve_can_pin_mux((13, 12)) == (1, CanPinMux.PINS_13_12)
        assert resolve_can_pin_mux((12, 13)) == (1, CanPinMux.PINS_12_13)
        assert resolve_can_pin_mux((1, 0)) == (0, CanPinMux.PIN_1_SWCAN)
        with pytest.raises(Sm2InvalidParameterError):
            resolve_can_pin_mux((7, 15))

        fc_filter = CanFilter.flow_control(
            rx_id=0x7E8,
            tx_id=0x7E0,
            pad_frame=True,
            pad_byte=0x00,
            rx_bs=0,
            rx_stmin=0,
            n_bs_ms=1000,
            n_cr_ms=1000,
            n_cs_ms=25,
            n_br_ms=40,
            wft_max=10,
        )
        raw_flt = fc_filter.encode()
        assert len(raw_flt) == CAN_FILTER_SIZE == 0x3B
        mask_id, pat_id, m_ea, p_ea, ftype, fc_ea, fc_id, iso_flags = struct.unpack_from(
            "<IIBBBBII", raw_flt, 0
        )
        assert mask_id == (0x7FF | CAN_ID_EXT_FLAG)
        assert pat_id == 0x7E8
        assert (m_ea, p_ea, ftype, fc_ea) == (0, 0, int(CanFilterType.FLOW_CONTROL), 0)
        assert fc_id == 0x7E0
        assert iso_flags & IsoTpFilterFlags.ENABLE_HW_FC
        assert iso_flags & IsoTpFilterFlags.FRAME_PAD
        assert iso_flags & IsoTpFilterFlags.OVERRIDE_RX_BS
        assert iso_flags & IsoTpFilterFlags.OVERRIDE_RX_STMIN
        # Verify 59-byte Flow Control filter timing & pad offsets against FUN_10037e10 + silicon:
        # +0x14=N_As, +0x18=N_Bs, +0x1C=N_Cs, +0x22=0xFF, +0x23=N_Ar, +0x27=N_Cr,
        # +0x2B=N_Br, +0x2F=wft_timeout, +0x3A=pad_byte
        n_as, n_bs, n_cs = struct.unpack_from("<III", raw_flt, 0x14)
        assert (n_as, n_bs, n_cs) == (1_000_000, 1_000_000, 25_000)
        assert raw_flt[0x22] == 0xFF
        n_ar, n_cr, n_br, wft_to = struct.unpack_from("<IIII", raw_flt, 0x23)
        assert (n_ar, n_cr, n_br, wft_to) == (1_000_000, 1_000_000, 40_000, 333_333)
        assert raw_flt[0x3A] == 0x00

        with pytest.raises(Sm2InvalidParameterError, match="ISO-TP timing"):
            CanFilter.flow_control(rx_id=0x7E8, tx_id=0x7E0, n_bs_ms=0)
        with pytest.raises(Sm2InvalidParameterError, match="16-bit range"):
            VprogConfig(vprog_mv=12000, vprog_pin_mask=0x10000).validate()

        cfg = AdapterConfig(
            can0=CanBusConfig(
                enabled=True,
                mode=2,
                pin_mux=CanPinMux.PINS_6_14,
                bitrate=500_000,
                periodic_messages=[
                    CanPeriodicMessage(interval_ms=200, arbitration_id=0x7DF, data=b"\x02\x3e\x00")
                ],
                filters=[fc_filter],
            ),
            can1=CanBusConfig(
                enabled=True,
                mode=2,
                pin_mux=CanPinMux.PINS_3_11,
                bitrate=125_000,
                listen_only=True,
                filters=[CanFilter.pass_all()],
            ),
        )
        p50, p51, p52 = encode_config_packets(cfg)
        assert len(p50) == 0x130 + CAN_FILTER_SIZE
        assert len(p51) == 0xB8 + CAN_FILTER_SIZE
        assert len(p52) == 0xB8
        # Verify CAN0 header at offset 0x78 in 0x50
        en0, mode0, mux0, flg0, br0, fd0, nf0 = struct.unpack_from("<BBBBIIB", p50, 0x78)
        assert (en0, mode0, mux0, flg0, br0, fd0, nf0) == (1, 2, 1, 0, 500_000, 0, 1)
        # Verify CAN1 header at offset 0x00 in 0x51
        en1, mode1, mux1, flg1, br1, fd1, nf1 = struct.unpack_from("<BBBBIIB", p51, 0x00)
        assert (en1, mode1, mux1, flg1, br1, fd1, nf1) == (1, 2, 2, 1, 125_000, 0, 1)

    def test_suart_kline_config_offsets_and_p3_clamp(self):
        suart = SuartConfig(
            enabled=True,
            baudrate=10400,
            tx_pin=7,
            rx_pin=7,
            l_pin=15,
            mode=SuartMode.ISO_KLINE,
            p4_min_ms=5,
            p3_min_ms=10,  # less than p1_max_ms=20 -> clamped to 20 unless overridden
            p1_max_ms=20,
            flags=SuartFlags.EVEN_PARITY,
        )
        cfg = AdapterConfig(
            suart=suart, pwm0=PwmConfig(enabled=True, pin=8, period_ns=1_000_000, ontime_ns=500_000)
        )
        p50, _, _ = encode_config_packets(cfg)
        # SUART block starts at 0x11 in 0x50
        en, baud, txp, rxp, lp, mode, p4, p3, _p2, dbits, sflags, _rxt, _wt, p1 = (
            struct.unpack_from("<BIBBBBHHHBHHHH", p50, 0x11)
        )
        assert (en, baud, txp, rxp, lp, mode) == (1, 10400, 7, 7, 15, 3)
        assert (p4, p3, p1, dbits, sflags) == (5, 20, 20, 8, int(SuartFlags.EVEN_PARITY))
        # PWM0 starts at 0x59
        pwm_flg, pwm_pin, period, ontime, _ = struct.unpack_from("<BBIII", p50, 0x59)
        assert (pwm_flg, pwm_pin, period, ontime) == (1, 8, 1_000_000, 500_000)

        # Ground and VBATT pins (4, 5, 16) must be rejected for K-Line
        for bad_pin in (4, 5, 16):
            with pytest.raises(Sm2InvalidParameterError):
                SuartConfig(enabled=True, tx_pin=bad_pin, rx_pin=bad_pin, l_pin=0).encode()
            with pytest.raises(Sm2InvalidParameterError):
                SuartConfig(enabled=True, tx_pin=7, rx_pin=7, l_pin=bad_pin).encode()


class TestCanShuttleAndAsyncEvents:
    def test_classic_and_fd_can_frame_block_alignment(self):
        assert can_frame_block_count(0) == 1
        assert can_frame_block_count(8) == 1
        assert can_frame_block_count(12) == 2
        assert can_frame_block_count(24) == 2
        assert can_frame_block_count(32) == 3
        assert can_frame_block_count(64) == 5

        f_std = Sm2CanFrame(arbitration_id=0x7E0, data=b"\x02\x21\x10\x00\x00\x00\x00\x00")
        f_ext = Sm2CanFrame(
            arbitration_id=0x18DA10F1,
            data=b"\xaa\xbb\xcc",
            is_extended_id=True,
            sw_can_hv_tx=True,
        )
        f_fd = Sm2CanFrame(
            arbitration_id=0x123,
            data=bytes(range(24)),
            is_fd=True,
            bitrate_switch=True,
            error_state_indicator=True,
        )

        # Verify exact wire bit positions: FD_BRS=0x20, FD_FORMAT=0x40, FD_ESI=0x80
        fd_brs_rec = encode_can_frame_record(
            Sm2CanFrame(arbitration_id=0x123, data=bytes(12), is_fd=True, bitrate_switch=True)
        )
        assert fd_brs_rec[1] == (0x40 | 0x20)
        fd_esi_rec = encode_can_frame_record(
            Sm2CanFrame(
                arbitration_id=0x123, data=bytes(12), is_fd=True, error_state_indicator=True
            )
        )
        assert fd_esi_rec[1] == (0x40 | 0x80)

        req = encode_can_shuttle_request(1, [f_std, f_ext, f_fd], max_rx_frames=100)
        assert req[:3] == struct.pack("<BH", 1, 100)
        # 16 + 16 + 32 = 64 bytes of TX frames
        assert len(req) == 3 + 64
        decoded = decode_can_frame_records(req, offset=3, default_bus_idx=1)
        assert len(decoded) == 3
        assert decoded[0].arbitration_id == 0x7E0
        assert decoded[0].data == f_std.data
        assert decoded[1].arbitration_id == 0x18DA10F1
        assert decoded[1].is_extended_id
        assert decoded[1].is_status_event
        assert decoded[2].is_fd
        assert decoded[2].bitrate_switch
        assert decoded[2].error_state_indicator
        assert decoded[2].data == bytes(range(24))

    def test_can_rx_status_event_and_termination_flag(self):
        # RX record with wire_id bit 29 set -> adapter status notification frame
        raw_status_rec = struct.pack(
            "<II8s",
            3,  # dlc=3, flags=0
            0x7E0 | CAN_ID_STATUS_EVENT_FLAG,
            bytes([0x00, int(CanStatusEventType.ISOTP_TX_ERROR), 0x00]).ljust(8, b"\x00"),
        )
        decoded = decode_can_frame_records(raw_status_rec)
        assert len(decoded) == 1
        assert decoded[0].is_status_event
        assert decoded[0].arbitration_id == 0x7E0
        assert decoded[0].status_event_type == CanStatusEventType.ISOTP_TX_ERROR

        cfg = AdapterConfig(global_flags=int(GlobalFlags.CAN_6_14_TERMINATION))
        p50, _, _ = encode_config_packets(cfg)
        assert p50[0x01] == int(GlobalFlags.CAN_6_14_TERMINATION) == 0x04

        # Corrupted DLC > 64 must be rejected
        bad_dlc_rec = struct.pack("<II8s", 65, 0x123, b"\x00" * 8)
        with pytest.raises(Sm2ProtocolError, match="invalid CAN shuttle dlc"):
            decode_can_frame_records(bad_dlc_rec)

    def test_can_shuttle_response_and_async_0xfe_tlv(self):
        fifo = FifoStatus(can0_tx_free=64, can0_rx_queued=1, suart_rx_queued=3)
        f = Sm2CanFrame(arbitration_id=0x7E8, data=b"\x03\x61\x10\x42", bus_idx=2)
        resp = encode_fifo_status(fifo) + encode_can_frame_record(f)
        st, rx = decode_can_shuttle_response(resp, bus_idx=0)
        assert st == fifo
        assert len(rx) == 1
        assert rx[0].arbitration_id == 0x7E8
        assert rx[0].data == b"\x03\x61\x10\x42"

        # Build an 0xFE TLV stream with CAN RX (bus 2), SUART RX words, and FIFO status
        can_rec = encode_can_frame_record(f, include_bus_idx=True)
        suart_bytes = struct.pack("<3H", 0x8055, 0x80AA, 0x4000)
        tlv = (
            struct.pack("<BBH", AsyncEventType.CAN_RX, 0, len(can_rec))
            + can_rec
            + struct.pack("<BBH", AsyncEventType.SUART_RX, 0, len(suart_bytes))
            + suart_bytes
            + struct.pack("<BBH", AsyncEventType.FIFO_STATUS, 0, 20)
            + encode_fifo_status(fifo)
        )
        ev = parse_async_events(tlv)
        assert len(ev.can_frames) == 1
        assert ev.can_frames[0].bus_idx == 2
        assert ev.can_frames[0].arbitration_id == 0x7E8
        assert ev.suart_words == [0x8055, 0x80AA, 0x4000]
        assert ev.fifo_status == fifo


class TestIsoTp0x0BAndKlineCodecs:
    def test_sync_isotp_0x0b_roundtrip(self):
        req = encode_isotp_exchange_request(
            tx_id=0x7E0,
            rx_id=0x7E8,
            pdu=b"\x21\x10",
            wait_for_response=True,
        )
        assert len(req) == 15 + 2
        flags, wire_tx, tx_ea, wire_rx, rx_ea, primary_tx = struct.unpack_from("<BIBIBI", req, 0)
        assert (flags, wire_tx, tx_ea, wire_rx, rx_ea, primary_tx) == (
            0x02,
            0x7E0,
            0,
            0x7E8,
            0,
            0x7E0,
        )
        assert req[15:] == b"\x21\x10"

        reply = struct.pack("<IB", 0x7E8, 0) + b"\x61\x10\x01\x02"
        rx_id, is_ext, ea, pdu = decode_isotp_exchange_response(reply)
        assert (rx_id, is_ext, ea, pdu) == (0x7E8, False, 0, b"\x61\x10\x01\x02")
        with pytest.raises(Sm2TimeoutError, match="no response"):
            decode_isotp_exchange_response(b"")

    def test_kline_checksum_and_suart_framing(self):
        msg = b"\x81\x10\xf1\x81"
        assert kline_checksum(msg) == 0x03
        framed = append_kline_checksum(msg)
        assert framed == b"\x81\x10\xf1\x81\x03"
        assert verify_and_strip_kline_checksum(framed) == msg
        with pytest.raises(Sm2ProtocolError, match="checksum mismatch"):
            verify_and_strip_kline_checksum(b"\x81\x10\xf1\x81\x04")

        tx_words = encode_suart_tx_words(b"\x81\x10")
        assert tx_words == [0x8081, 0x8010]
        req = encode_suart_shuttle_request(tx_words, max_rx_words=128)
        assert req[:4] == struct.pack("<BBH", 0, 0, 128)
        assert req[4:] == struct.pack("<2H", 0x8081, 0x8010)

        # 0x1000 is P1_MAX end-of-message gap; 0x4000 is RX_BREAK (ignored for frame split)
        msgs, partial = extract_suart_messages(
            [0x8083, 0x80F1, 0x8010, 0x80C1, 0x1000, 0x4000, 0x80AA, 0x80BB]
        )
        assert msgs == [b"\x83\xf1\x10\xc1"]
        assert bytes(partial) == b"\xaa\xbb"

    def test_five_baud_and_fast_init_codecs(self):
        req5 = encode_five_baud_init_request(
            0x33,
            flags=FiveBaudFlags.ISO9141 | FiveBaudFlags.AUTO_BAUD,
            timings=FiveBaudTimings(
                w1_max_ms=300, w2_max_ms=500, w3_max_ms=300, w4_max_ms=300, w4_min_ms=35, w5_ms=50
            ),
        )
        assert len(req5) == 19
        res5 = decode_five_baud_init_response(struct.pack("<IBBB", 10400, 0x08, 0x08, 1) + b"\xcc")
        assert res5.detected_baudrate == 10400
        assert res5.keywords == b"\x08\x08"
        assert res5.extra_bytes == b"\xcc"

        op_timed, payload_timed = encode_fast_init_request(
            b"\x81\x10\xf1\x81",
            timings=FastInitTimings(t_idle_ms=300, t_inil_ms=25, t_wup_ms=50),
            max_rx_bytes=0x1020,
        )
        assert op_timed == Opcode.FAST_INIT_TIMED
        assert payload_timed[:8] == struct.pack("<HHHH", 300, 25, 50, 0x1020)
        assert payload_timed[8:] == b"\x81\x10\xf1\x81\x03"

        op_def, payload_def = encode_fast_init_request(
            b"\x81\x10\xf1\x81", timings=None, append_checksum=False
        )
        assert op_def == Opcode.FAST_INIT
        assert payload_def == struct.pack("<H", 0x1020) + b"\x81\x10\xf1\x81"
