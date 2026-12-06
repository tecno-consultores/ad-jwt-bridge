# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

FROM sinfallas/base-python-uv@sha256:74c174a5e7f7eaa76a37f76e299ef0262e072e2c892b15fd4b4273c6f7a6175d AS uv-bin

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS builder

WORKDIR /app

COPY --from=uv-bin /usr/local/bin/uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_CACHE_DIR=/tmp/uv-cache \
    PYTHONDONTWRITEBYTECODE=1

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src

RUN uv sync --frozen --no-dev --no-editable \
    && chmod -R a+rX /app/.venv \
    && rm -rf /tmp/uv-cache

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime

WORKDIR /app

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --home-dir /app --no-create-home appuser \
    && mkdir -p /app/certs \
    && chown -R appuser:appgroup /app

COPY --from=builder /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:${PATH}" \
    HOME="/tmp" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONUNBUFFERED="1" \
    APP_ENV="production"

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

CMD ["uvicorn", "ad_jwt_bridge.api.routes:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
