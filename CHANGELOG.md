# Changelog

All notable changes to `nulz-sm2` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2027-01-02

### Fixed
- `Sm2UsbTransport` open-time `0x86` sync ping now runs a bounded recovery sequence on failure: clears Bulk OUT/IN halts, drains stale unread Bulk IN bytes, and escalates once to a USB device reset (with interface re-claim and fail-closed physical-port re-enumeration) before failing out and cleanly releasing USB resources.

## [0.2.0] - 2026-12-28

### Added
- Dedicated full-duplex background CAN worker (`Sm2CanStream`, `Sm2CanStreamStats`, and `Sm2Device.open_can_stream()`) coalescing TX submissions and RX `0x1C` shuttles with TX FIFO backpressure and epoch-synchronized `flush()`.
- Monotonic sub-batch host timestamp pacing (`CanBatchTimestampPacer`) with shared high-resolution monotonic clock epochs (`Sm2Device.monotonic_clock`) anchored for coarse Windows timers, eliminating batch-quantized timestamps and backward timestamp jumps across bus reconfigurations.
- Structured USB I/O error classification (`Sm2UsbIoError` with `recovered` state) and bounded pipe recovery (`clear_halt`, full stale Bulk IN drain up to max packet size, and `0x86` echo resynchronization) with configurable `pipe_recovery_budget_s`.
- Optional `clock` and `wall_clock` parameters on `Sm2Device.open()` and `Sm2UsbTransport.open()` so `0x1C` frames, `0xFE` async events, and `Sm2CanStream` share one monotonic epoch.

### Changed
- `0x1C` (`CAN_SHUTTLE_J2534`) Bulk IN reads now use a single transfer with reusable buffers to eliminate 30..366 ms polling gaps and adapter RX FIFO overflows under high CAN bus load.
- Idempotent transaction retries after `Sm2UsbIoError` run through the unified transport error and recovery boundary, resynchronizing on retry timeouts and keeping active streams alive across bounded transient I/O errors.
- `Sm2Device.configure_can()` (including `open_isotp()`) and `open_can_stream()` now enforce single active stream per bus invariants; `disable_can()` closes active streams on the target bus before locking.

### Fixed
- Timeout-triggered USB desynchronization now runs bounded pipe resynchronization and escalates exhausted stream timeouts to `Sm2DisconnectedError`.
- TX backpressure now activates reliably when initial `can_tx_free` is zero instead of overflowing the adapter TX FIFO.
- Stale Bulk IN draining now covers full 4114-byte packets even when `ASYNC_EVENTS` or `SUART` forces 64-byte reads.

## [0.1.2] - 2026-12-26

### Added
- Package-level `nulz_sm2.__version__` export verified against distribution metadata in CI and release smoke tests.
- Automated PyPI publishing via OIDC Trusted Publishing in `.github/workflows/release.yml`.

## [0.1.1] - 2026-12-25

### Added
- Native Windows fallback for adapters bound to the official Scanmatik USB-NDIS driver (`SmNdis`), supporting single-adapter bulk access without replacing the kernel driver.
- Strict static analysis and quality gate suite (`ruff`, `ty`, `deptry`, `vulture`, `actionlint`, `shellcheck`, `tombi`, file limits, `pre-commit`, and locked `uv.lock`).

### Fixed
- Hardened Windows SmNdis handle shutdown, fail-closed ping, link selection, and isolation of failed or timed-out exchanges.

## [0.1.0] - 2026-12-22

### Added
- Initial native user-space `pyusb` / `libusb` driver and wire protocol specification (`PROTOCOL.md`) for Scanmatik 2 / 2 Pro USB adapters (`VID 0x20A2`, `PID 0x0001`).
- Raw CAN and CAN-FD support via `0x1C` (`CAN_SHUTTLE_J2534`), hardware acceptance filters, OBD pin multiplexer routing, optional 120-ohm termination, and `python-can` plugin entry point (`interface="sm2"`).
- Hardware ISO-TP channels with MCU Flow-Control offload (`j2534_hw_fc`) and synchronous `0x0B` (`sync_0b`) exchange.
- K-Line / SUART support (`ISO9141`, `ISO14230`, 5-baud init, fast init, `0x1D` streaming shuttle).
- Battery voltage (`READ_VBATT`), programming voltage (`5..24V`, `SHORT_TO_GROUND`, `VOLTAGE_OFF`), and `nulz-sm2` diagnostic CLI.

[0.2.1]: https://github.com/nulz-org/sm2/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/nulz-org/sm2/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/nulz-org/sm2/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/nulz-org/sm2/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/nulz-org/sm2/releases/tag/v0.1.0
