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
	uvicorn mock_servers.main:app --reload --port 9000

run:
	python -m fwaudit.cli
