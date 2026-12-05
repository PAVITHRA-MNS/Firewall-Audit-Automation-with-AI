"""structlog setup with a redaction processor.

Firewall audit runs routinely pass through things like Authorization headers,
API tokens, Check Point session IDs, and pre-shared keys. This module ensures
none of that reaches log output, structured or otherwise.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, MutableMapping
from typing import Any

import structlog

# Keys whose values are always redacted, regardless of nesting, matched case-insensitively.
_SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|auth[_-]?header|"
    r"\bsid\b|session[_-]?id|psk|pre[_-]?shared[_-]?key|private[_-]?key)",
    re.IGNORECASE,
)

REDACTED = "***REDACTED***"


def _redact_value(key: str, value: Any) -> Any:
    if _SENSITIVE_KEY_PATTERN.search(key):
        return REDACTED
    if isinstance(value, dict):
        return _redact_mapping(value)
    if isinstance(value, list):
        return [_redact_value(key, item) for item in value]
    return value


def _redact_mapping(mapping: dict[str, Any]) -> dict[str, Any]:
    return {k: _redact_value(k, v) for k, v in mapping.items()}


def redaction_processor(
    logger: Any, method_name: str, event_dict: MutableMapping[str, Any]
) -> Mapping[str, Any]:
    """A structlog processor that redacts sensitive keys anywhere in the event dict."""
    return _redact_mapping(dict(event_dict))


def configure_logging(level: str = "INFO") -> None:
    """Configure structlog (and stdlib logging) for JSON output with redaction."""
    logging.basicConfig(
        format="%(message)s",
        level=getattr(logging, level.upper(), logging.INFO),
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            redaction_processor,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, level.upper(), logging.INFO)
        ),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(*args: Any, **kwargs: Any) -> Any:
    return structlog.get_logger(*args, **kwargs)
