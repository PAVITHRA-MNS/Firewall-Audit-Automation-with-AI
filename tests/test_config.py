"""Tests for config.py: settings loading and targets YAML parsing."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from fwaudit.config import AuthMethod, Settings, TargetConfig, Vendor, load_targets


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    settings = Settings(_env_file=None)
    assert settings.llm_provider.value == "anthropic"
    assert settings.llm_temperature == 0.0
    assert settings.fwaudit_verify_tls is True


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_MODEL", "gpt-4.1")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-a-real-key")
    settings = Settings(_env_file=None)
    assert settings.llm_provider.value == "openai"
    assert settings.llm_model == "gpt-4.1"
    assert settings.openai_api_key is not None
    assert settings.openai_api_key.get_secret_value() == "sk-test-not-a-real-key"


def test_settings_repr_never_leaks_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-super-secret")
    settings = Settings(_env_file=None)
    assert "sk-ant-super-secret" not in repr(settings)
    assert "sk-ant-super-secret" not in str(settings)


def test_target_config_requires_matching_secret_field() -> None:
    with pytest.raises(ValidationError, match="token_env_var"):
        TargetConfig(
            name="fw1",
            vendor=Vendor.FORTIGATE,
            host="10.0.0.1",
            port=443,
            auth_method=AuthMethod.TOKEN,
        )


def test_target_config_resolve_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MY_TOKEN", "super-secret-token")
    target = TargetConfig(
        name="fw1",
        vendor=Vendor.FORTIGATE,
        host="10.0.0.1",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="MY_TOKEN",
    )
    assert target.resolve_secret() == "super-secret-token"


def test_target_config_resolve_secret_missing_env_var_raises() -> None:
    target = TargetConfig(
        name="fw1",
        vendor=Vendor.FORTIGATE,
        host="10.0.0.1",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="DEFINITELY_UNSET_VAR_XYZ",
    )
    with pytest.raises(ValueError, match="DEFINITELY_UNSET_VAR_XYZ"):
        target.resolve_secret()


def test_target_config_repr_never_leaks_secret_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MY_TOKEN", "super-secret-token")
    target = TargetConfig(
        name="fw1",
        vendor=Vendor.FORTIGATE,
        host="10.0.0.1",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="MY_TOKEN",
    )
    assert "super-secret-token" not in repr(target)


def test_load_targets_from_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORTIGATE_TOKEN", "tok")
    monkeypatch.setenv("CHECKPOINT_KEY", "key")
    yaml_content = """
    targets:
      - name: fortigate-lab
        vendor: fortigate
        host: 127.0.0.1
        port: 8443
        auth_method: token
        token_env_var: FORTIGATE_TOKEN
        verify_tls: false
        vdom: root

      - name: checkpoint-lab
        vendor: checkpoint
        host: 127.0.0.1
        port: 8444
        auth_method: api_key
        api_key_env_var: CHECKPOINT_KEY
        verify_tls: false
    """
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text(yaml_content, encoding="utf-8")

    targets = load_targets(targets_file)

    assert len(targets) == 2
    assert targets[0].name == "fortigate-lab"
    assert targets[0].vendor is Vendor.FORTIGATE
    assert targets[1].resolve_secret() == "key"


def test_load_targets_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_targets(tmp_path / "does-not-exist.yaml")


def test_load_targets_duplicate_names_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TOK", "x")
    yaml_content = """
    targets:
      - name: dup
        vendor: fortigate
        host: 1.1.1.1
        port: 443
        auth_method: token
        token_env_var: TOK
      - name: dup
        vendor: fortigate
        host: 2.2.2.2
        port: 443
        auth_method: token
        token_env_var: TOK
    """
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text(yaml_content, encoding="utf-8")
    with pytest.raises(ValidationError, match="duplicate target names"):
        load_targets(targets_file)
