# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Pruebas unitarias y de concurrencia async real para los endpoints FastAPI."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ad_jwt_bridge.api.routes import build_ad_client, create_app, get_ad_client
from ad_jwt_bridge.api.security import JWTKeyring
from ad_jwt_bridge.core.config import Settings
from ad_jwt_bridge.ldap_service.client import ADConnectionError, ADUserInfo


class _FakeADClient:
    def __init__(
        self,
        *,
        delay_seconds: float = 0.0,
        raise_connection_error: bool = False,
    ) -> None:
        self._delay = delay_seconds
        self._raise_connection_error = raise_connection_error

    def authenticate_and_get_groups(self, username: str, password: str) -> ADUserInfo | None:
        if self._delay > 0:
            time.sleep(self._delay)
        if self._raise_connection_error:
            raise ADConnectionError("AD inalcanzable simulado")
        if username == "admin_mock" and password == "fake-correct-pass-123":
            return ADUserInfo(
                username="admin_mock",
                display_name="Admin Mock Real",
                groups=("Admins", "TI, Soporte"),
            )
        return None


def _verify_token_against_jwks(
    token: str,
    jwks_dict: dict[str, Any],
    *,
    issuer: str = "ad-jwt-bridge",
    audience: str = "test-audience",
) -> dict[str, Any]:
    header = jwt.get_unverified_header(token)
    jwk_set = jwt.PyJWKSet.from_dict(jwks_dict)
    signing_key = jwk_set[header["kid"]]
    decoded: dict[str, Any] = jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        issuer=issuer,
        audience=audience,
        options={"require": ["exp", "iat", "nbf", "jti", "iss", "sub", "aud"]},
    )
    return decoded


def test_cors_allows_configured_origin_and_blocks_unauthorized(
    make_test_app: Callable[..., FastAPI],
) -> None:
    app = make_test_app(settings_overrides={"ALLOWED_ORIGINS": "http://frontend-service.local"})
    with TestClient(app) as client:
        allowed_resp = client.options(
            "/.well-known/jwks.json",
            headers={
                "Origin": "http://frontend-service.local",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert allowed_resp.status_code == 200
        assert (
            allowed_resp.headers.get("access-control-allow-origin")
            == "http://frontend-service.local"
        )

        blocked_resp = client.options(
            "/.well-known/jwks.json",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in blocked_resp.headers


def test_health_ready_metrics_and_oshp_headers(
    make_test_app: Callable[..., FastAPI],
    session_rsa_keys: dict[str, Any],
) -> None:
    app = make_test_app(settings_overrides={"APP_ENV": "production"})
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "healthy"
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["x-frame-options"] == "DENY"
        assert "strict-transport-security" in health.headers
        assert "content-security-policy" in health.headers

        ready = client.get("/ready")
        assert ready.status_code == 200
        assert ready.json()["status"] == "ready"
        assert ready.json()["jwks_keys_loaded"] == 1

        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "http_requests_total" in metrics.text

        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404

    app_unloaded = create_app(
        settings=Settings(
            APP_ENV="qa_test",
            PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
        ),
        keyring=None,
    )
    degraded_client = TestClient(app_unloaded)
    degraded_resp = degraded_client.get("/ready")
    assert degraded_resp.status_code == 503
    assert degraded_resp.json()["status"] == "degraded"


def test_lifespan_loads_keyring_from_private_key_path(
    session_rsa_keys: dict[str, Any],
) -> None:
    cfg = Settings(
        APP_ENV="qa_test",
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
        PREVIOUS_PUBLIC_KEY_PATH=str(session_rsa_keys["secondary_public_path"]),
    )
    app = create_app(settings=cfg, keyring=None)
    with TestClient(app) as client:
        jwks_resp = client.get("/.well-known/jwks.json")
        assert jwks_resp.status_code == 200
        assert "public" in jwks_resp.headers["cache-control"]
        assert len(jwks_resp.json()["keys"]) == 2


def test_service_credentials_fail_closed_and_multi_client_jwt_verification(
    make_test_app: Callable[..., FastAPI],
) -> None:
    app_closed = make_test_app(
        settings_overrides={
            "SERVICE_CLIENT_ID": None,
            "SERVICE_CLIENT_SECRET": None,
            "SERVICE_CLIENTS_JSON": None,
        }
    )
    with TestClient(app_closed) as client:
        legacy_val = "secreto-" + "robusto-123"
        denied = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "microservicio-cliente",
                "client_secret": legacy_val,
            },
        )
        assert denied.status_code == 401
        assert denied.json()["error"] == "invalid_client"
        assert "no-store" in denied.headers["cache-control"]
        assert "Basic" in denied.headers["www-authenticate"]

    clients_json = json.dumps(
        {
            "billing-svc": {
                "secret": "fake-billing-secret-9876543210",
                "roles": ["billing:write"],
                "audience": "billing-api",
            }
        }
    )
    app_multi = make_test_app(settings_overrides={"SERVICE_CLIENTS_JSON": clients_json})
    with TestClient(app_multi) as client:
        jwks = client.get("/.well-known/jwks.json").json()
        resp = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "billing-svc",
                "client_secret": "fake-billing-secret-9876543210",
            },
        )
        assert resp.status_code == 200
        assert "no-store" in resp.headers["cache-control"]
        body = resp.json()
        assert body["token_type"] == "bearer"
        assert body["expires_in"] == 7200
        claims = _verify_token_against_jwks(body["access_token"], jwks, audience="billing-api")
        assert claims["sub"] == "billing-svc"
        assert claims["type"] == "service"
        assert claims["roles"] == ["billing:write"]

        bad_secret = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "billing-svc",
                "client_secret": "fake-wrong-secret-0000000000",
            },
        )
        assert bad_secret.status_code == 401

        missing_secret = client.post(
            "/token",
            data={"grant_type": "client_credentials", "client_id": "billing-svc"},
        )
        assert missing_secret.status_code == 401


def test_user_password_grant_cryptographic_jwt_errors_and_503_distinction(
    make_test_app: Callable[..., FastAPI],
) -> None:
    app = make_test_app()
    app.dependency_overrides[get_ad_client] = lambda: _FakeADClient()
    with TestClient(app) as client:
        jwks = client.get("/.well-known/jwks.json").json()
        ok = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "admin_mock",
                "password": "fake-correct-pass-123",
            },
        )
        assert ok.status_code == 200
        body = ok.json()
        assert body["expires_in"] == 3600
        claims = _verify_token_against_jwks(body["access_token"], jwks)
        assert claims["sub"] == "admin_mock"
        assert claims["display_name"] == "Admin Mock Real"
        assert claims["type"] == "user"
        assert claims["roles"] == ["Admins", "TI, Soporte"]

        bad_creds = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "admin_mock",
                "password": "fake-wrong-password",
            },
        )
        assert bad_creds.status_code == 401
        assert bad_creds.json()["error"] == "invalid_grant"
        assert bad_creds.headers["www-authenticate"] == "Bearer"

        missing_pwd = client.post(
            "/token",
            data={"grant_type": "password", "username": "admin_mock"},
        )
        assert missing_pwd.status_code == 400
        assert missing_pwd.json()["error"] == "invalid_request"

        blank_user = client.post(
            "/token",
            data={"grant_type": "password", "username": "   ", "password": "fake-password"},
        )
        assert blank_user.status_code == 400

        unsupported = client.post("/token", data={"grant_type": "implicit"})
        assert unsupported.status_code == 400
        assert unsupported.json()["error"] == "unsupported_grant_type"

        missing_grant = client.post("/token", data={})
        assert missing_grant.status_code == 422

    app_down = make_test_app()
    app_down.dependency_overrides[get_ad_client] = lambda: _FakeADClient(
        raise_connection_error=True
    )
    with TestClient(app_down) as client_down:
        outage = client_down.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "admin_mock",
                "password": "fake-correct-pass-123",
            },
        )
        assert outage.status_code == 503
        assert outage.json()["error"] == "temporarily_unavailable"


def test_rate_limiting_enforces_429_per_ip_and_per_user(
    make_test_app: Callable[..., FastAPI],
) -> None:
    app = make_test_app(
        settings_overrides={
            "RATE_LIMIT_MAX_ATTEMPTS": 2,
            "RATE_LIMIT_WINDOW_SECONDS": 60,
        }
    )
    app.dependency_overrides[get_ad_client] = lambda: _FakeADClient()
    with TestClient(app) as client:
        for _ in range(2):
            resp = client.post(
                "/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": "fake-service-client",
                    "client_secret": "fake-wrong-secret",
                },
            )
            assert resp.status_code == 401
        throttled = client.post(
            "/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "fake-service-client",
                "client_secret": "fake-wrong-secret",
            },
        )
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) >= 1

    app_user_limit = make_test_app(
        settings_overrides={
            "RATE_LIMIT_MAX_ATTEMPTS": 10,
            "RATE_LIMIT_WINDOW_SECONDS": 60,
        }
    )
    app_user_limit.dependency_overrides[get_ad_client] = lambda: _FakeADClient()
    with TestClient(app_user_limit) as client_u:
        # Pre-seed user bucket to hit user limit before IP limit
        for _ in range(10):
            app_user_limit.state.rate_limiter.check_and_record("user:locked_target")
        user_throttled = client_u.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "locked_target",
                "password": "fake-password-123",
            },
        )
        assert user_throttled.status_code == 429
        assert "retry-after" in user_throttled.headers


@pytest.mark.asyncio
async def test_slow_ad_auth_does_not_block_async_event_loop(
    make_test_app: Callable[..., FastAPI],
) -> None:
    """Verifica que una consulta LDAP bloqueante (0.35s) no congele /jwks.json ni /health."""
    app = make_test_app()
    app.dependency_overrides[get_ad_client] = lambda: _FakeADClient(delay_seconds=0.35)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        login_task = asyncio.create_task(
            async_client.post(
                "/token",
                data={
                    "grant_type": "password",
                    "username": "admin_mock",
                    "password": "fake-correct-pass-123",
                },
            )
        )
        await asyncio.sleep(0.05)
        jwks_started = time.monotonic()
        jwks_resp = await async_client.get("/.well-known/jwks.json")
        jwks_elapsed = time.monotonic() - jwks_started
        login_resp = await login_task

    assert jwks_resp.status_code == 200
    assert login_resp.status_code == 200
    assert jwks_elapsed < 0.2, f"El event loop quedó bloqueado: JWKS tardó {jwks_elapsed:.3f}s"


def test_build_ad_client_propagates_all_settings(tmp_path: Path) -> None:
    ca_file = tmp_path / "ad-ca.crt"
    ca_file.write_text("dummy", encoding="utf-8")
    cfg = Settings(
        AD_URL="ldaps://dc01.corp.local:636",
        AD_DOMAIN="corp.local",
        AD_SEARCH_BASE="dc=corp,dc=local",
        AD_TIMEOUT=12,
        AD_TLS_VERIFY=True,
        AD_CA_CERT_PATH=str(ca_file),
        AD_TLS_ALLOW_INSECURE_LEGACY=False,
    )
    ad_client = build_ad_client(cfg)
    assert ad_client.config.server_uri == "ldaps://dc01.corp.local:636"
    assert ad_client.config.domain == "corp.local"
    assert ad_client.config.search_base == "dc=corp,dc=local"
    assert ad_client.config.timeout == 12
    assert ad_client.config.ca_cert_path == str(ca_file)
    assert ad_client.use_ssl is True
    assert ad_client.tls_config is not None


def test_get_ad_client_default_path_without_override(
    make_test_app: Callable[..., FastAPI],
) -> None:
    app = make_test_app(
        settings_overrides={"AD_URL": "ldap://127.0.0.1:1", "AD_TIMEOUT": 1},
    )
    with TestClient(app) as client:
        resp = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "someone",
                "password": "fake-password-123",
            },
        )
        assert resp.status_code == 503
        assert resp.json()["error"] == "temporarily_unavailable"


def test_validation_error_in_development_exposes_details_and_docs(
    session_rsa_keys: dict[str, Any],
) -> None:
    cfg = Settings(
        APP_ENV="development",
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
    )
    app = create_app(settings=cfg, keyring=JWTKeyring(session_rsa_keys["primary_key"]))
    with TestClient(app) as client:
        assert client.get("/docs").status_code == 200
        bad = client.post("/token", data={})
        assert bad.status_code == 422
        assert isinstance(bad.json()["detail"], list)
