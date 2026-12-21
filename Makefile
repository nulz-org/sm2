SHELL := /bin/sh
.DEFAULT_GOAL := help

UV ?= uv

.PHONY: help setup lint format check test build

help:
	@printf '%s\n' \
		'Usage: make <target>' \
		'' \
		'Targets:' \
		'  setup   Install dev environment via uv.' \
		'  lint    Run ruff, ty, deptry, vulture, file limits, and actionlint.' \
		'  format  Auto-format Python files with ruff.' \
		'  check   Run full static analysis and unit tests.' \
		'  test    Run pytest.' \
		'  build   Build wheel and sdist into dist/.'

setup:
	$(UV) sync

format:
	$(UV) run ruff format .

lint:
	$(UV) run ruff check .
	$(UV) run ruff format --check .
	$(UV) run ty check
	$(UV) run deptry .
	$(UV) run vulture
	$(UV) run python scripts/check_file_limits.py
	$(UV) run actionlint

test:
	$(UV) run pytest

check: lint test

build:
	$(UV) build
