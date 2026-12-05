.PHONY: install lint typecheck test mock-up run

install:
	uv pip install -e ".[dev]"

lint:
	ruff check src tests

typecheck:
	mypy src

test:
	pytest

mock-up:
	python -m mock_servers.main

run:
	python -m fwaudit.cli
