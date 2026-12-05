FROM python:3.11-slim

# Non-root user: the container never needs root, and nothing it does should run as root.
RUN useradd --create-home --uid 1000 fwaudit
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY mock_servers ./mock_servers

RUN pip install --no-cache-dir .

RUN mkdir -p /app/audit_data && chown -R fwaudit:fwaudit /app
USER fwaudit

ENV FWAUDIT_DATA_DIR=/app/audit_data
ENV FWAUDIT_LOG_LEVEL=INFO

# Default: a self-contained demo that needs no real firewall or LLM — normalises
# the fortigate_a mock fixture, runs every deterministic check, maps findings to
# CIS Firewall, prints the result, and persists it under /app/audit_data.
CMD ["python", "-m", "fwaudit.cli", "audit-offline", "--fixture", "fortigate_a", "--framework", "CIS Firewall"]
