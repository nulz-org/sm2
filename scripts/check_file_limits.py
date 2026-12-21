"""Enforce physical line-count limits from ``[tool.file_limits]`` in ``pyproject.toml``."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class FileLimitsConfig:
    max_lines: int
    test_max_lines: int
    exclude: tuple[str, ...]


@dataclass(frozen=True)
class Violation:
    path: Path
    lines: int
    limit: int
    kind: str


def load_config(pyproject_path: Path) -> FileLimitsConfig:
    with pyproject_path.open("rb") as fh:
        data = tomllib.load(fh)
    section = data.get("tool", {}).get("file_limits")
    if section is None:
        raise ValueError(f"missing [tool.file_limits] in {pyproject_path}")
    if not isinstance(section, dict):
        raise TypeError(f"[tool.file_limits] in {pyproject_path} must be a table")
    max_lines = section.get("max_lines")
    test_max_lines = section.get("test_max_lines")
    if not isinstance(max_lines, int) or isinstance(max_lines, bool) or max_lines <= 0:
        raise ValueError("[tool.file_limits].max_lines must be a positive integer")
    if (
        not isinstance(test_max_lines, int)
        or isinstance(test_max_lines, bool)
        or test_max_lines <= 0
    ):
        raise ValueError("[tool.file_limits].test_max_lines must be a positive integer")
    raw_exclude = section.get("exclude", [])
    if not isinstance(raw_exclude, list) or not all(isinstance(x, str) for x in raw_exclude):
        raise ValueError("[tool.file_limits].exclude must be a list of strings")
    return FileLimitsConfig(
        max_lines=max_lines,
        test_max_lines=test_max_lines,
        exclude=tuple(item.strip("/") for item in raw_exclude),
    )


def is_excluded(rel_path: Path, exclude: tuple[str, ...]) -> bool:
    posix = rel_path.as_posix()
    parts = rel_path.parts
    for entry in exclude:
        if "/" in entry:
            if posix == entry or posix.startswith(f"{entry}/"):
                return True
        elif entry in parts:
            return True
    return False


def is_test_file(rel_path: Path) -> bool:
    return (
        "tests" in rel_path.parts
        or rel_path.name.startswith("test_")
        or rel_path.name == "conftest.py"
    )


def count_physical_lines(path: Path) -> int:
    with path.open("r", encoding="utf-8") as fh:
        return sum(1 for _ in fh)


def discover_python_files(root: Path, exclude: tuple[str, ...]) -> list[Path]:
    git_dir = root / ".git"
    git_bin = shutil.which("git")
    if git_dir.exists() and git_bin is not None:
        proc = subprocess.run(  # noqa: S603
            [git_bin, "ls-files", "--cached", "--others", "--exclude-standard", "*.py"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            files: list[Path] = []
            for raw in proc.stdout.splitlines():
                rel = Path(raw)
                full = root / rel
                if full.is_file() and not full.is_symlink() and not is_excluded(rel, exclude):
                    files.append(rel)
            return sorted(files)

    files = []
    for path in root.rglob("*.py"):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root)
        if not is_excluded(rel, exclude):
            files.append(rel)
    return sorted(files)


def check_files(
    root: Path,
    config: FileLimitsConfig,
    explicit_paths: list[str] | None = None,
) -> list[Violation]:
    if explicit_paths is not None:
        candidates: list[Path] = []
        for raw in explicit_paths:
            path = Path(raw)
            resolved = path.resolve() if path.is_absolute() else (root / path).resolve()
            if not resolved.is_file() or resolved.suffix != ".py":
                continue
            try:
                rel = resolved.relative_to(root.resolve())
            except ValueError:
                continue
            if not is_excluded(rel, config.exclude):
                candidates.append(rel)
        candidates = sorted(set(candidates))
    else:
        candidates = discover_python_files(root, config.exclude)

    violations: list[Violation] = []
    for rel in candidates:
        lines = count_physical_lines(root / rel)
        if is_test_file(rel):
            limit = config.test_max_lines
            kind = "test"
        else:
            limit = config.max_lines
            kind = "prod"
        if lines > limit:
            violations.append(Violation(path=rel, lines=lines, limit=limit, kind=kind))
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root containing pyproject.toml (default: repository root)",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional Python file paths to check instead of scanning the full repository",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    config = load_config(root / "pyproject.toml")
    violations = check_files(root, config, args.paths or None)
    if violations:
        for item in sorted(violations, key=lambda v: (-v.lines, v.path.as_posix())):
            sys.stderr.write(
                f"{item.path.as_posix()}: {item.lines} lines exceeds "
                f"{item.kind} limit of {item.limit}\n"
            )
        sys.stderr.write(
            f"file_limits: {len(violations)} file(s) exceed line limits "
            f"(prod <= {config.max_lines}, test <= {config.test_max_lines})\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
