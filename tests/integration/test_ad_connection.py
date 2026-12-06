# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Pruebas manuales E2E contra el controlador Active Directory real (requiere .env)."""

from __future__ import annotations

import os
from typing import Any

import jwt
import pytest
from fastapi.testclient import TestClient

from ad_jwt_bridge.api.routes import create_app
from ad_jwt_bridge.api.security import JWTKeyring
from ad_jwt_bridge.core.config import Settings

pytestmark = [pytest.mark.integration, pytest.mark.real_ad]


def _require_real_ad_env() -> tuple[str, str, str, str, str, int]:
    ad_url = os.getenv("AD_URL")
    ad_domain = os.getenv("AD_DOMAIN")
    search_base = os.getenv("AD_SEARCH_BASE")
    username = os.getenv("TEST_AD_USER")
    password = os.getenv("TEST_AD_PASSWORD")
    timeout = int(os.getenv("AD_TIMEOUT", "5"))
    if (
        ad_url is None
        or ad_domain is None
        or search_base is None
        or username is None
        or password is None
    ):
        pytest.skip("Faltan variables AD_URL/AD_DOMAIN/AD_SEARCH_BASE/TEST_AD_* en .env.")
    return ad_url, ad_domain, search_base, username, password, timeout


def test_real_ad_e2e_token_and_jwks_verification(session_rsa_keys: dict[str, Any]) -> None:
    """Valida flujo completo POST /token -> JWT -> /.well-known/jwks.json contra el AD real."""
    ad_url, ad_domain, search_base, username, password, timeout = _require_real_ad_env()
    cfg = Settings(
        APP_ENV="qa_test",
        AD_URL=ad_url,
        AD_DOMAIN=ad_domain,
        AD_SEARCH_BASE=search_base,
        AD_TIMEOUT=timeout,
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
        JWT_AUDIENCE="real-ad-check",
    )
    app = create_app(settings=cfg, keyring=JWTKeyring(session_rsa_keys["primary_key"]))
    with TestClient(app) as client:
        resp = client.post(
            "/token",
            data={"grant_type": "password", "username": username, "password": password},
        )
        assert resp.status_code == 200, f"Fallo autenticando contra AD real: {resp.text}"
        token = resp.json()["access_token"]
        jwks = client.get("/.well-known/jwks.json").json()
        kid = jwt.get_unverified_header(token)["kid"]
        decoded = jwt.decode(
            token,
            jwt.PyJWKSet.from_dict(jwks)[kid].key,
            algorithms=["RS256"],
            issuer="ad-jwt-bridge",
            audience="real-ad-check",
        )
        assert decoded["sub"] == username
        assert isinstance(decoded["roles"], list)


def test_real_ad_nonexistent_user_returns_401_without_lockout(
    session_rsa_keys: dict[str, Any],
) -> None:
    """Valida rechazo 401 usando cuenta inexistente para no bloquear TEST_AD_USER."""
    ad_url, ad_domain, search_base, _, _, timeout = _require_real_ad_env()
    cfg = Settings(
        APP_ENV="qa_test",
        AD_URL=ad_url,
        AD_DOMAIN=ad_domain,
        AD_SEARCH_BASE=search_base,
        AD_TIMEOUT=timeout,
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
    )
    app = create_app(settings=cfg, keyring=JWTKeyring(session_rsa_keys["primary_key"]))
    with TestClient(app) as client:
        resp = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "qa-nonexistent-probe-user",
                "password": "fake-invalid-probe-password-123",
            },
        )
        assert resp.status_code == 401
        assert resp.json()["error"] == "invalid_grant"
