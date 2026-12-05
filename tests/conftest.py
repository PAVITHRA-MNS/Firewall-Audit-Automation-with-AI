"""Shared pytest fixtures for mock-server and client integration tests."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from mock_servers.checkpoint_app import create_app as create_checkpoint_app
from mock_servers.fortigate_app import create_app as create_fortigate_app


@pytest.fixture
def fortigate_app() -> FastAPI:
    return create_fortigate_app()


@pytest.fixture
def checkpoint_app() -> FastAPI:
    return create_checkpoint_app()


@pytest_asyncio.fixture
async def fortigate_http(fortigate_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=fortigate_app)
    async with httpx.AsyncClient(transport=transport, base_url="https://fgt.example") as client:
        yield client


@pytest_asyncio.fixture
async def checkpoint_http(checkpoint_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=checkpoint_app)
    async with httpx.AsyncClient(transport=transport, base_url="https://cp.example") as client:
        yield client
