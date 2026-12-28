# nulz-sm2

## Boundaries

- Runtime dependency is `pyusb` only (`python-can` and `libusb-package` are optional extras); keep public exports in `src/nulz_sm2/__init__.py` (`__all__`).
- Keep `PROTOCOL.md` in sync with wire-format, opcode, status, or timing changes; preserve fail-closed framing and bounded pipe recovery.

## Release & SemVer

- Follows SemVer 2.0.0.
- Version bumps update `pyproject.toml`, `src/nulz_sm2/__init__.py` (`__version__`), `uv.lock`, and `CHANGELOG.md` in the same PR.
- Every PR with user-visible changes updates `CHANGELOG.md` under the target version (`## [X.Y.Z] - YYYY-MM-DD`).
- Releases are cut by pushing tag `vX.Y.Z` on `master` (`.github/workflows/release.yml`).

## Gates & Git

- Run `make check`, `uv run --frozen pytest`, `uv run --frozen --extra can pytest`, and `make build` before committing.
- Work on a branch and merge to `master` via PR using Conventional Commits (`type(scope): description`), English only, no AI attribution.
