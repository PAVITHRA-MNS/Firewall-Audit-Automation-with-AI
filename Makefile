.PHONY: install lint typecheck test mock-up run agent-diagram

install:
	uv pip install -e ".[dev]"

lint:
	ruff check src tests mock_servers

typecheck:
	mypy src

test:
	pytest

mock-up:
	python -m mock_servers.main

run:
	python -m fwaudit.cli

agent-diagram:
	python -c "import sys; sys.path.insert(0, 'tests'); from fakes import FakeChatModel; from fwaudit.agent.nodes.intake import IntakePlan; from fwaudit.agent.nodes.triage import TriageResult; from fwaudit.agent.graph import build_audit_graph; g = build_audit_graph(llm=FakeChatModel({IntakePlan: [IntakePlan(targets=[])], TriageResult: [TriageResult(items=[])]}), available_targets=[]); print(g.get_graph().draw_mermaid())"
