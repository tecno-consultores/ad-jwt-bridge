# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Integración real sin mocks contra el contenedor efímero LDAP/LDAPS (RFC 4511)."""

from __future__ import annotations

import os
import time
from typing import Any

import jwt
import pytest
from fastapi.testclient import TestClient

from ad_jwt_bridge.api.routes import create_app
from ad_jwt_bridge.api.security import JWTKeyring
from ad_jwt_bridge.core.config import Settings

pytestmark = pytest.mark.integration


def _ldap_env() -> tuple[str, int, int, str]:
    host = os.getenv("QA_LDAP_HOST", "")
    if not host:
        pytest.skip("QA_LDAP_HOST no definido; ejecuta 'make qa-integration'.")
    return (
        host,
        int(os.getenv("QA_LDAP_PORT", "3389")),
        int(os.getenv("QA_LDAPS_PORT", "3636")),
        os.getenv("QA_LDAP_CA_CERT", "/tmp/ldap-certs/ca.crt"),  # noqa: S108
    )


def _decode_via_jwks(client: TestClient, token: str) -> dict[str, Any]:
    jwks = client.get("/.well-known/jwks.json").json()
    header = jwt.get_unverified_header(token)
    signing_key = jwt.PyJWKSet.from_dict(jwks)[header["kid"]]
    decoded: dict[str, Any] = jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        issuer="ad-jwt-bridge",
        audience="integration-aud",
        options={"require": ["exp", "iat", "nbf", "jti", "iss", "sub", "aud"]},
    )
    return decoded


def test_real_ldap_plain_e2e_token_and_escaped_groups(
    session_rsa_keys: dict[str, Any],
) -> None:
    """Valida flujo real FastAPI -> LDAP TCP (puerto 3389) -> JWT firmado -> JWKS."""
    host, ldap_port, _, _ = _ldap_env()
    cfg = Settings(
        APP_ENV="qa_test",
        AD_URL=f"ldap://{host}:{ldap_port}",
        AD_DOMAIN="dominio.local",
        AD_SEARCH_BASE="dc=dominio,dc=local",
        AD_TIMEOUT=3,
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
        JWT_AUDIENCE="integration-aud",
    )
    app = create_app(settings=cfg, keyring=JWTKeyring(session_rsa_keys["primary_key"]))
    with TestClient(app) as client:
        ok = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "jdoe",
                "password": "fake-ad-pass-123456",
            },
        )
        assert ok.status_code == 200
        claims = _decode_via_jwks(client, ok.json()["access_token"])
        assert claims["sub"] == "jdoe"
        assert claims["display_name"] == "Juan Doe"
        assert claims["roles"] == ["Admins", "TI, Soporte"]

        no_groups = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "nogroups@dominio.local",
                "password": "fake-nogroups-123456",
            },
        )
        assert no_groups.status_code == 200
        ng_claims = _decode_via_jwks(client, no_groups.json()["access_token"])
        assert ng_claims["sub"] == "nogroups"
        assert ng_claims["display_name"] == "nogroups"
        assert ng_claims["roles"] == []

        bad = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "jdoe",
                "password": "fake-wrong-password-999",
            },
        )
        assert bad.status_code == 401
        assert bad.json()["error"] == "invalid_grant"


def test_real_ldaps_strict_ca_validation_and_mitm_rejection(
    session_rsa_keys: dict[str, Any],
) -> None:
    """Verifica LDAPS real: pasa con CA confiable, rechaza sin CA y permite legacy opt-in."""
    host, _, ldaps_port, ca_cert = _ldap_env()

    # 1. Con CA válida -> 200 OK
    cfg_trusted = Settings(
        APP_ENV="qa_test",
        AD_URL=f"ldaps://{host}:{ldaps_port}",
        AD_DOMAIN="dominio.local",
        AD_SEARCH_BASE="dc=dominio,dc=local",
        AD_TIMEOUT=3,
        AD_TLS_VERIFY=True,
        AD_CA_CERT_PATH=ca_cert,
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
        JWT_AUDIENCE="integration-aud",
    )
    app_trusted = create_app(
        settings=cfg_trusted, keyring=JWTKeyring(session_rsa_keys["primary_key"])
    )
    with TestClient(app_trusted) as client:
        ok = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "jdoe",
                "password": "fake-ad-pass-123456",
            },
        )
        assert ok.status_code == 200
        assert _decode_via_jwks(client, ok.json()["access_token"])["sub"] == "jdoe"

    # 2. Sin CA confiable y con verificación estricta -> 503 (certificado autofirmado rechazado)
    cfg_untrusted = Settings(
        APP_ENV="qa_test",
        AD_URL=f"ldaps://{host}:{ldaps_port}",
        AD_DOMAIN="dominio.local",
        AD_SEARCH_BASE="dc=dominio,dc=local",
        AD_TIMEOUT=3,
        AD_TLS_VERIFY=True,
        AD_CA_CERT_PATH=None,
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
        JWT_AUDIENCE="integration-aud",
    )
    app_untrusted = create_app(
        settings=cfg_untrusted, keyring=JWTKeyring(session_rsa_keys["primary_key"])
    )
    with TestClient(app_untrusted) as client:
        rejected = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "jdoe",
                "password": "fake-ad-pass-123456",
            },
        )
        assert rejected.status_code == 503
        assert rejected.json()["error"] == "temporarily_unavailable"

    # 3. Modo opt-in explícito AD_TLS_ALLOW_INSECURE_LEGACY=true -> 200 OK
    cfg_legacy = Settings(
        APP_ENV="qa_test",
        AD_URL=f"ldaps://{host}:{ldaps_port}",
        AD_DOMAIN="dominio.local",
        AD_SEARCH_BASE="dc=dominio,dc=local",
        AD_TIMEOUT=3,
        AD_TLS_ALLOW_INSECURE_LEGACY=True,
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
        JWT_AUDIENCE="integration-aud",
    )
    app_legacy = create_app(
        settings=cfg_legacy, keyring=JWTKeyring(session_rsa_keys["primary_key"])
    )
    with TestClient(app_legacy) as client:
        ok_legacy = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "jdoe",
                "password": "fake-ad-pass-123456",
            },
        )
        assert ok_legacy.status_code == 200


def test_real_ldap_receive_timeout_returns_503_promptly(
    session_rsa_keys: dict[str, Any],
) -> None:
    """Verifica que AD lento (4s) corta realmente por AD_TIMEOUT=1 devolviendo 503."""
    host, ldap_port, _, _ = _ldap_env()
    cfg = Settings(
        APP_ENV="qa_test",
        AD_URL=f"ldap://{host}:{ldap_port}",
        AD_DOMAIN="dominio.local",
        AD_SEARCH_BASE="dc=dominio,dc=local",
        AD_TIMEOUT=1,
        PRIVATE_KEY_PATH=str(session_rsa_keys["primary_private_path"]),
        JWT_AUDIENCE="integration-aud",
    )
    app = create_app(settings=cfg, keyring=JWTKeyring(session_rsa_keys["primary_key"]))
    with TestClient(app) as client:
        started = time.monotonic()
        resp = client.post(
            "/token",
            data={
                "grant_type": "password",
                "username": "slowuser",
                "password": "fake-slow-pass-123456",
            },
        )
        elapsed = time.monotonic() - started
        assert resp.status_code == 503
        assert resp.json()["error"] == "temporarily_unavailable"
        assert elapsed < 3.0, f"AD_TIMEOUT=1 no cortó a tiempo ({elapsed:.2f}s)"
