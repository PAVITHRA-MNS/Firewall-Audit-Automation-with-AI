"""Application configuration.

Settings are loaded from environment variables / `.env` via pydantic-settings.
Firewall targets are loaded from a separate YAML file (`targets.yaml`) whose
secret fields are *names* of environment variables, never inline values — the
actual secret is only resolved at the point of use via `TargetConfig.resolve_secret`.
"""

from __future__ import annotations

import os
from enum import Enum
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from fwaudit.models.enums import Vendor as Vendor  # re-exported for client/target config use


class LLMProvider(str, Enum):
    ANTHROPIC = "anthropic"
    OPENAI = "openai"


class AuthMethod(str, Enum):
    TOKEN = "token"
    API_KEY = "api_key"
    USER_PASSWORD = "user_password"


class TargetConfig(BaseModel):
    """Connection details for a single firewall target.

    Secret values (tokens, API keys, passwords) are never stored directly on
    this model — only the *name* of the environment variable that holds them.
    Call `resolve_secret()` to fetch the value at the point of use.
    """

    name: str
    vendor: Vendor
    host: str
    port: int = Field(gt=0, lt=65536)
    auth_method: AuthMethod
    verify_tls: bool = True
    ca_bundle: str | None = None
    timeout: float = 30.0

    # FortiGate-specific
    vdom: str | None = None

    # Check Point-specific
    domain: str | None = None

    # Secret references — env var NAMES only
    token_env_var: str | None = None
    api_key_env_var: str | None = None
    username: str | None = None
    password_env_var: str | None = None

    @model_validator(mode="after")
    def _check_auth_fields(self) -> TargetConfig:
        if self.auth_method is AuthMethod.TOKEN and not self.token_env_var:
            raise ValueError(f"target {self.name!r}: auth_method 'token' requires token_env_var")
        if self.auth_method is AuthMethod.API_KEY and not self.api_key_env_var:
            raise ValueError(
                f"target {self.name!r}: auth_method 'api_key' requires api_key_env_var"
            )
        if self.auth_method is AuthMethod.USER_PASSWORD and not (
            self.username and self.password_env_var
        ):
            raise ValueError(
                f"target {self.name!r}: auth_method 'user_password' requires "
                "username and password_env_var"
            )
        return self

    def resolve_secret(self) -> str:
        """Fetch the secret value for this target's auth method from the environment.

        Raises ValueError if the referenced environment variable is unset, so
        misconfiguration fails loudly instead of silently sending an empty credential.
        """
        env_var_name = {
            AuthMethod.TOKEN: self.token_env_var,
            AuthMethod.API_KEY: self.api_key_env_var,
            AuthMethod.USER_PASSWORD: self.password_env_var,
        }[self.auth_method]
        assert env_var_name is not None  # guaranteed by _check_auth_fields
        value = os.environ.get(env_var_name)
        if not value:
            raise ValueError(
                f"target {self.name!r}: environment variable {env_var_name!r} "
                "is not set (or empty)"
            )
        return value

    def __repr__(self) -> str:
        # Defensive: never let a target render its secret env var's value, only its name.
        return (
            f"TargetConfig(name={self.name!r}, vendor={self.vendor!r}, "
            f"host={self.host!r}, port={self.port!r}, auth_method={self.auth_method!r})"
        )


class TargetsFile(BaseModel):
    targets: list[TargetConfig] = Field(default_factory=list)

    @field_validator("targets")
    @classmethod
    def _unique_names(cls, targets: list[TargetConfig]) -> list[TargetConfig]:
        names = [t.name for t in targets]
        duplicates = {n for n in names if names.count(n) > 1}
        if duplicates:
            raise ValueError(f"duplicate target names in targets file: {sorted(duplicates)}")
        return targets


def load_targets(path: str | Path) -> list[TargetConfig]:
    """Load and validate firewall targets from a YAML file."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"targets file not found: {file_path}")
    raw = yaml.safe_load(file_path.read_text(encoding="utf-8")) or {}
    return TargetsFile.model_validate(raw).targets


class Settings(BaseSettings):
    """Top-level application settings, loaded from environment / `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    llm_provider: LLMProvider = LLMProvider.ANTHROPIC
    llm_model: str = "claude-sonnet-5-5"
    llm_temperature: float = 0.0
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None

    fwaudit_targets_file: str = "targets.yaml"
    fwaudit_default_timeout: float = 30.0
    fwaudit_verify_tls: bool = True
    fwaudit_log_level: str = "INFO"
    fwaudit_data_dir: str = "./audit_data"

    def load_targets(self) -> list[TargetConfig]:
        return load_targets(self.fwaudit_targets_file)


def get_settings() -> Settings:
    """Construct Settings from the environment (fresh each call; cheap and side-effect-free)."""
    return Settings()
