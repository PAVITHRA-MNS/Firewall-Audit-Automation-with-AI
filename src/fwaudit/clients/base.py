"""Shared async HTTP client machinery for vendor API clients.

Every outgoing request passes through `guard()` first, which subclasses implement to
enforce a vendor-specific read-only allowlist. This is the single choke point that
makes the hard "never write to a firewall" constraint enforceable in code rather than
just in prompts: `ReadOnlyViolation` is raised *before* anything goes over the wire.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from types import TracebackType
from typing import Any, Self

import httpx
from tenacity import AsyncRetrying, retry_if_exception_type, stop_after_attempt, wait_exponential

from fwaudit.logging_config import get_logger

logger = get_logger(__name__)


class ReadOnlyViolation(RuntimeError):
    """Raised when client code attempts a non-allowlisted (potentially mutating) call."""


class FirewallApiError(RuntimeError):
    """Raised when a firewall API call returns an error response."""

    def __init__(self, status_code: int, payload: Any) -> None:
        super().__init__(f"firewall API error (status {status_code}): {payload}")
        self.status_code = status_code
        self.payload = payload


def unwrap_json(response: httpx.Response) -> Any:
    """Parse a response body as JSON and raise FirewallApiError on a 4xx/5xx status."""
    try:
        body = response.json()
    except ValueError:
        body = response.text
    if response.status_code >= 400:
        raise FirewallApiError(response.status_code, body)
    return body


class AsyncApiClientBase(ABC):
    """Common async HTTP machinery: TLS options, retries, redacted logging, and the
    read-only guard. Subclasses add vendor-specific request helpers on top of
    `request()` and must implement `guard()`.
    """

    def __init__(
        self,
        base_url: str,
        *,
        verify_tls: bool = True,
        ca_bundle: str | None = None,
        timeout: float = 30.0,
        max_retries: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        verify: bool | str = ca_bundle if (ca_bundle and verify_tls) else verify_tls
        self._client = httpx.AsyncClient(
            base_url=base_url,
            verify=verify,
            timeout=timeout,
            transport=transport,
        )
        self._max_retries = max_retries

    @abstractmethod
    def guard(self, method: str, path: str, json_body: Any) -> None:
        """Raise ReadOnlyViolation if this request is not on the read-only allowlist."""

    async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        self.guard(method, path, kwargs.get("json"))
        logger.debug(
            "http_request", method=method, path=path, params=kwargs.get("params"),
            json=kwargs.get("json"),
        )

        response: httpx.Response | None = None
        async for attempt in AsyncRetrying(
            reraise=True,
            stop=stop_after_attempt(self._max_retries),
            wait=wait_exponential(multiplier=0.1, max=2),
            retry=retry_if_exception_type(httpx.TransportError),
        ):
            with attempt:
                response = await self._client.request(method, path, **kwargs)
                if response.status_code >= 500:
                    raise httpx.TransportError(f"server error {response.status_code}")

        assert response is not None
        logger.debug(
            "http_response", method=method, path=path, status_code=response.status_code
        )
        return response

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()
