"""Run both mock firewall servers (FortiGate and Check Point) concurrently.

Usage: `python -m mock_servers.main` (or `make mock-up`). Ports are configurable via
MOCK_FORTIGATE_PORT / MOCK_CHECKPOINT_PORT (defaults 9001 / 9002).
"""

from __future__ import annotations

import asyncio
import os

import uvicorn

from mock_servers.checkpoint_app import app as checkpoint_app
from mock_servers.fortigate_app import app as fortigate_app

FORTIGATE_PORT = int(os.environ.get("MOCK_FORTIGATE_PORT", "9001"))
CHECKPOINT_PORT = int(os.environ.get("MOCK_CHECKPOINT_PORT", "9002"))


async def _run() -> None:
    fortigate_config = uvicorn.Config(
        fortigate_app, host="127.0.0.1", port=FORTIGATE_PORT, log_level="info"
    )
    checkpoint_config = uvicorn.Config(
        checkpoint_app, host="127.0.0.1", port=CHECKPOINT_PORT, log_level="info"
    )
    servers = [uvicorn.Server(fortigate_config), uvicorn.Server(checkpoint_config)]
    print(f"Mock FortiGate API:   http://127.0.0.1:{FORTIGATE_PORT}")
    print(f"Mock Check Point API: http://127.0.0.1:{CHECKPOINT_PORT}")
    await asyncio.gather(*(server.serve() for server in servers))


def main() -> None:
    asyncio.run(_run())


if __name__ == "__main__":
    main()
