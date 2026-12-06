#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Smoke Test E2E real de Dockerfile y docker-compose.yml (anti-regresión de despliegue).

LC_ALL=C
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

export COMPOSE_PARALLEL_LIMIT=1
SMOKE_PROJECT="ad-jwt-bridge-smoke-$$"
SMOKE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/qa-11x-smoke.XXXXXX")"
SMOKE_PORT="${SMOKE_PORT:-18089}"
SMOKE_OVERRIDE="${SMOKE_TMP}/docker-compose.smoke.override.yml"

cleanup() {
  docker compose -p "${SMOKE_PROJECT}" -f "${REPO_ROOT}/docker-compose.yml" -f "${SMOKE_OVERRIDE}" \
    down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${SMOKE_TMP}"
}
trap cleanup EXIT INT TERM

echo "🔍 [Smoke] 1/5 Validando sintaxis de docker-compose.yml..."
docker compose -f "${REPO_ROOT}/docker-compose.yml" config -q

echo "🏗️ [Smoke] 2/5 Construyendo imagen de producción (Dockerfile + uv.lock)..."
docker compose -p "${SMOKE_PROJECT}" -f "${REPO_ROOT}/docker-compose.yml" build api

echo "🔒 [Smoke] 3/5 Verificando imagen aislada (non-root UID 10001 + import sin dev)..."
docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
  ad-jwt-bridge:local sh -c 'test "$(id -u)" != "0" && python -c "import ad_jwt_bridge; from ad_jwt_bridge.api.routes import create_app; assert create_app().docs_url is None"'

echo "🔑 [Smoke] 4/5 Generando clave RSA efímera con ./setup_certs.sh y levantando docker-compose.yml..."
"${REPO_ROOT}/setup_certs.sh" --output-dir "${SMOKE_TMP}/certs" >/dev/null

cat >"${SMOKE_OVERRIDE}" <<EOF
services:
  api:
    restart: "no"
    user: "$(id -u):$(id -g)"
    ports: !override
      - "127.0.0.1:${SMOKE_PORT}:8000"
    volumes: !override
      - "${SMOKE_TMP}/certs:/app/certs:ro"
    environment:
      APP_ENV: "production"
      JWT_ISSUER: "ad-jwt-bridge"
      JWT_AUDIENCE: "smoke-audience"
      SERVICE_CLIENT_ID: "fake-smoke-client"
      SERVICE_CLIENT_SECRET: "fake-smoke-secret-value-1234567890"
EOF

docker compose -p "${SMOKE_PROJECT}" -f "${REPO_ROOT}/docker-compose.yml" -f "${SMOKE_OVERRIDE}" \
  up -d --wait --wait-timeout 60 api

SMOKE_NET="${SMOKE_PROJECT}_default"

echo "🧪 [Smoke] 5/5 Ejecutando pruebas HTTP reales, verificación PyJWKClient y persistencia tras reinicio..."
TOKEN_OUT="$(docker run --rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true \
  --network "${SMOKE_NET}" -u "$(id -u):$(id -g)" -e HOME=/tmp \
  ad-jwt-bridge:local python -c '
import json, urllib.error, urllib.parse, urllib.request
import jwt

base = "http://api:8000"

with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
    assert r.status == 200
    assert json.loads(r.read())["status"] == "healthy"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"

with urllib.request.urlopen(f"{base}/ready", timeout=5) as r:
    assert r.status == 200
    ready = json.loads(r.read())
    assert ready["status"] == "ready"
    assert ready["jwks_keys_loaded"] == 1

for hidden in ("/docs", "/redoc", "/openapi.json"):
    try:
        urllib.request.urlopen(f"{base}{hidden}", timeout=5)
        raise AssertionError(f"{hidden} debe estar deshabilitado en production")
    except urllib.error.HTTPError as err:
        assert err.code == 404

with urllib.request.urlopen(f"{base}/metrics", timeout=5) as r:
    assert r.status == 200
    assert "http_requests_total" in r.read().decode("utf-8")

bad_body = urllib.parse.urlencode({
    "grant_type": "client_credentials",
    "client_id": "fake-smoke-client",
    "client_secret": "fake-wrong-secret-0000000000",
}).encode("utf-8")
bad_req = urllib.request.Request(f"{base}/token", data=bad_body, method="POST")
try:
    urllib.request.urlopen(bad_req, timeout=5)
    raise AssertionError("Credenciales inválidas debieron devolver 401")
except urllib.error.HTTPError as err:
    assert err.code == 401
    assert "no-store" in err.headers.get("Cache-Control", "")
    assert json.loads(err.read())["error"] == "invalid_client"

ok_body = urllib.parse.urlencode({
    "grant_type": "client_credentials",
    "client_id": "fake-smoke-client",
    "client_secret": "fake-smoke-secret-value-1234567890",
}).encode("utf-8")
ok_req = urllib.request.Request(f"{base}/token", data=ok_body, method="POST")
with urllib.request.urlopen(ok_req, timeout=5) as r:
    assert r.status == 200
    assert "no-store" in r.headers.get("Cache-Control", "")
    token_data = json.loads(r.read())
    token = token_data["access_token"]
    assert token_data["token_type"] == "bearer"
    assert token_data["expires_in"] == 7200

jwks_client = jwt.PyJWKClient(f"{base}/.well-known/jwks.json", timeout=5)
signing_key = jwks_client.get_signing_key_from_jwt(token)
claims = jwt.decode(
    token,
    signing_key.key,
    algorithms=["RS256"],
    issuer="ad-jwt-bridge",
    audience="smoke-audience",
    options={"require": ["exp", "iat", "nbf", "jti", "iss", "sub", "aud"]},
)
assert claims["sub"] == "fake-smoke-client"
assert claims["type"] == "service"
assert claims["roles"] == ["internal"]
print(token)
')"

docker compose -p "${SMOKE_PROJECT}" -f "${REPO_ROOT}/docker-compose.yml" -f "${SMOKE_OVERRIDE}" \
  restart api >/dev/null

docker compose -p "${SMOKE_PROJECT}" -f "${REPO_ROOT}/docker-compose.yml" -f "${SMOKE_OVERRIDE}" \
  up -d --wait --wait-timeout 60 api >/dev/null

docker run --rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true \
  --network "${SMOKE_NET}" -u "$(id -u):$(id -g)" -e HOME=/tmp -e PREV_TOKEN="${TOKEN_OUT}" \
  ad-jwt-bridge:local python -c '
import os, jwt
token = os.environ["PREV_TOKEN"]
jwks_client = jwt.PyJWKClient("http://api:8000/.well-known/jwks.json", timeout=5)
signing_key = jwks_client.get_signing_key_from_jwt(token)
claims = jwt.decode(
    token,
    signing_key.key,
    algorithms=["RS256"],
    issuer="ad-jwt-bridge",
    audience="smoke-audience",
)
assert claims["sub"] == "fake-smoke-client"
'

echo "✅ [Smoke] Dockerfile, docker-compose.yml, JWKS/PyJWKClient y persistencia tras reinicio verificados."
