"""Minimal diagnostic CLI for verifying a Scanmatik 2 / 2 Pro USB adapter."""

from __future__ import annotations

import argparse
import sys
import time
from typing import TYPE_CHECKING

import usb.core
import usb.util

from nulz_sm2.device import Sm2Device
from nulz_sm2.errors import Sm2Error
from nulz_sm2.transport import find_sm2_usb_devices

if TYPE_CHECKING:
    from collections.abc import Sequence


def _parse_pins(raw: str) -> tuple[int, int]:
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(f"expected PIN_H,PIN_L (e.g. 6,14), got {raw!r}")
    try:
        return int(parts[0]), int(parts[1])
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid pin numbers in {raw!r}") from exc


def _cmd_list() -> int:
    devices = find_sm2_usb_devices()
    if not devices:
        sys.stdout.write("No Scanmatik 2 / 2 Pro USB devices found (VID=0x20A2, PID=0x0001).\n")
        return 1
    for idx, dev in enumerate(devices):
        serial = ""
        if getattr(dev, "iSerialNumber", 0):
            try:
                serial = str(usb.util.get_string(dev, dev.iSerialNumber) or "")
            except (usb.core.USBError, OSError, ValueError, NotImplementedError):
                serial = ""
        bus = getattr(dev, "bus", None)
        addr = getattr(dev, "address", None)
        sys.stdout.write(f"[{idx}] bus={bus} address={addr} serial={serial or '<unavailable>'}\n")
    return 0


def _open_from_args(args: argparse.Namespace) -> Sm2Device:
    if args.serial is not None:
        return Sm2Device.open(serial=args.serial)
    return Sm2Device.open(index=args.index)


def _cmd_info(args: argparse.Namespace) -> int:
    with _open_from_args(args) as dev:
        info = dev.device_info or dev.get_device_info()
        voltages = dev.read_voltages()
        sys.stdout.write(
            f"Hardware : {info.hw_type.name} (hw_type={int(info.hw_type)}, "
            f"hw_flags=0x{info.hw_flags:02X})\n"
            f"Serial   : {info.serial_number}\n"
            f"FW build : 0x{info.fw_build:08X}\n"
            f"Boot ver : 0x{info.boot_version:08X}\n"
            f"App ver  : 0x{info.app_version:08X} (running={info.is_app_running})\n"
            f"Caps     : cap_mask=0x{info.cap_mask:08X} extra_caps=0x{info.extra_caps:04X}\n"
            f"VBATT    : {voltages.vbatt_v:.3f} V ({voltages.vbatt_mv} mV)\n"
            f"Vprog    : {voltages.vprog_v:.3f} V ({voltages.vprog_mv} mV)\n"
        )
    return 0


def _cmd_vbatt(args: argparse.Namespace) -> int:
    with _open_from_args(args) as dev:
        voltages = dev.read_voltages()
        sys.stdout.write(
            f"VBATT={voltages.vbatt_v:.3f}V ({voltages.vbatt_mv} mV) "
            f"VPROG={voltages.vprog_v:.3f}V ({voltages.vprog_mv} mV)\n"
        )
    return 0


def _cmd_can_dump(args: argparse.Namespace) -> int:
    with _open_from_args(args) as dev:
        bus_idx = dev.configure_can(
            bitrate=args.bitrate,
            pins=args.pins,
            fd_data_bitrate=args.data_bitrate if args.fd else 0,
            listen_only=args.listen_only,
            termination_120_ohm=True if args.termination else None,
        )
        deadline = time.monotonic() + args.duration if args.duration > 0 else None
        seen = 0
        try:
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    break
                timeout = (
                    0.2 if deadline is None else min(0.2, max(0.01, deadline - time.monotonic()))
                )
                frames = dev.recv_can_frames(bus_idx, max_frames=256, timeout_s=timeout)
                for frame in frames:
                    if frame.is_status_event:
                        continue
                    id_fmt = (
                        f"{frame.arbitration_id:08X}"
                        if frame.is_extended_id
                        else f"{frame.arbitration_id:03X}"
                    )
                    tag = "FD" if frame.is_fd else "CAN"
                    sys.stdout.write(
                        f"{frame.timestamp_s:.6f} {tag}{bus_idx} {id_fmt} "
                        f"[{len(frame.data)}] {frame.data.hex(' ').upper()}\n"
                    )
                    seen += 1
                    if args.count > 0 and seen >= args.count:
                        sys.stdout.flush()
                        return 0
                if frames:
                    sys.stdout.flush()
        except KeyboardInterrupt:
            pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nulz-sm2",
        description="Diagnostic CLI for Scanmatik 2 / 2 Pro USB adapters over libusb.",
    )
    parser.add_argument("--index", type=int, default=0, help="USB device index (default: 0)")
    parser.add_argument("--serial", type=str, default=None, help="USB serial string selector")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="List connected SM2 / SM2 Pro USB devices")
    sub.add_parser("info", help="Query adapter identity, firmware versions, and voltages")
    sub.add_parser("vbatt", help="Read OBD pin 16 VBATT and Vprog voltages")

    dump = sub.add_parser("can-dump", help="Dump CAN / CAN-FD frames to stdout")
    dump.add_argument("--bitrate", type=int, default=500_000, help="CAN arbitration bitrate")
    dump.add_argument("--pins", type=_parse_pins, default=(6, 14), help="OBD pin pair (e.g. 6,14)")
    dump.add_argument("--fd", action="store_true", help="Enable CAN-FD")
    dump.add_argument("--data-bitrate", type=int, default=2_000_000, help="CAN-FD data bitrate")
    dump.add_argument("--listen-only", action="store_true", help="Configure CAN listen-only mode")
    dump.add_argument(
        "--termination",
        action="store_true",
        help="Enable internal 120-ohm termination resistor on CAN pins 6/14",
    )
    dump.add_argument(
        "--duration", type=float, default=0.0, help="Stop after N seconds (0=forever)"
    )
    dump.add_argument("--count", type=int, default=0, help="Stop after N frames (0=unlimited)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return _cmd_list()
        if args.command == "info":
            return _cmd_info(args)
        if args.command == "vbatt":
            return _cmd_vbatt(args)
        if args.command == "can-dump":
            return _cmd_can_dump(args)
    except Sm2Error as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    return 0


__all__ = ["build_parser", "main"]
