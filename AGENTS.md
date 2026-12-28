# nulz-sm2 - Contributor and Agent Rules

Repository: `nulz-org/sm2`
Package: **`nulz-sm2`** (native user-space Python driver and wire protocol specification for Scanmatik 2 / 2 Pro USB adapters).

---

## Core Architectural Boundaries

1. **Pure User-Space Transport & Minimal Runtime Dependencies**:
   - Keep runtime dependencies minimal (`pyusb>=1.2.1` only; `python-can` and `libusb-package` remain optional extras).
   - Maintain cross-platform support across macOS, Linux, and Windows (`libusb` plus native Windows SmNdis fallback).
   - Keep all public symbols exported consistently from `src/nulz_sm2/__init__.py` (`__all__`).

2. **Protocol Fidelity**:
   - Keep [`PROTOCOL.md`](PROTOCOL.md) aligned with any wire-format, opcode, status code, or timing contract changes in `src/nulz_sm2/`.
   - Never fabricate or silently reuse stale USB replies after an incomplete exchange or timeout; preserve fail-closed framing and bounded pipe recovery invariants.

3. **File Size Hygiene**:
   - Respect `[tool.file_limits]` in `pyproject.toml` (`max_lines = 800`, `test_max_lines = 1500`), enforced by `scripts/check_file_limits.py`.

---

## Release & SemVer Policy

- `nulz-sm2` follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html):
  - While in `0.x`:
    - **MINOR** (`0.Y.0`): Backward-compatible public API additions, new adapter capabilities, or significant behavioral upgrades (and breaking changes only when explicitly documented).
    - **PATCH** (`0.Y.Z`): Bug fixes, transport/timing hardening, documentation, and build/CI maintenance.
  - Starting at `1.0.0`:
    - **MAJOR**: Breaking changes to public Python APIs, CLI flags, or `python-can` interface contracts.
    - **MINOR**: Backward-compatible API or protocol additions.
    - **PATCH**: Backward-compatible bug fixes and maintenance.
- **Single-Version Parity**: Whenever bumping the version, update all three locations in the same commit/PR:
  1. `pyproject.toml` (`[project].version`)
  2. `src/nulz_sm2/__init__.py` (`__version__`)
  3. `uv.lock` (regenerated via `uv lock`)
- **Mandatory `CHANGELOG.md` Maintenance**:
  - Maintain [`CHANGELOG.md`](CHANGELOG.md) in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.
  - Every PR that introduces user-visible features, API/protocol changes, bug fixes, or a version bump must update `CHANGELOG.md` in the same PR.
  - Before cutting a release tag `vX.Y.Z`, ensure all release changes are grouped under `## [X.Y.Z] - YYYY-MM-DD` (not left under `Unreleased`) with an updated comparison link at the bottom of `CHANGELOG.md`.
- **Release Flow**:
  - Merge the version-bumped PR (with updated `CHANGELOG.md`) into `master`.
  - Create and push an annotated Git tag `vX.Y.Z` on `master` matching `pyproject.toml` and `__version__`.
  - `.github/workflows/release.yml` verifies tag/version parity and `origin/master` ancestry, runs static analysis, cross-platform tests, and wheel/sdist smoke tests, then publishes to PyPI via OIDC Trusted Publishing and creates the GitHub Release.

---

## Required Verification Gates

Run all gates locally before committing; the same checks run in `.github/workflows/ci.yml`:

| Gate | Command | Scope |
| --- | --- | --- |
| Static Analysis | `make check` | `ruff`, `ruff format --check`, `deptry`, `vulture`, `check_file_limits`, `actionlint`, `shellcheck`, `tombi`, strict `ty` |
| Standalone Tests | `uv run --frozen pytest` | Core driver, transport, stream, protocol, ISO-TP, and K-Line tests |
| `python-can` Tests | `uv run --frozen --extra can pytest` | Full suite including `Sm2CanBus` integration |
| Distribution Smoke Test | `make build` | Builds wheel and sdist and verifies isolated import + `__version__` parity |

---

## Code Style & Git Conventions

- Write all repository code, docstrings, comments, documentation, `CHANGELOG.md` entries, and commit messages in clean, neutral, professional English.
- Never commit or push directly to `master`. Always work on a dedicated feature branch (`feat/...`, `fix/...`, `chore/...`) and merge via a pull request.
- Use Conventional Commits: `type(scope): concise present-tense description` (for example, `feat(can): add background CAN stream`, `fix(transport): bound pipe recovery deadline`).
- Do not include AI, model, or tool attribution trailers or footers in commits, code, PRs, or documentation.
