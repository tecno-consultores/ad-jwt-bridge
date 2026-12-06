# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Fixtures de Pytest 100% aislados en tmp_path (nunca contaminan ./certs/)."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ad_jwt_bridge.api.routes import create_app
from ad_jwt_bridge.api.security import JWTKeyring
from ad_jwt_bridge.core.config import Settings


def _write_keypair(
    directory: Path,
    prefix: str,
    private_key: rsa.RSAPrivateKey,
) -> tuple[Path, Path]:
    priv_path = directory / f"{prefix}_private.pem"
    pub_path = directory / f"{prefix}_public.pem"
    priv_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv_path, pub_path


@pytest.fixture(scope="session")
def rsa_private_key() -> rsa.RSAPrivateKey:
    """Clave privada RSA primaria de sesión en memoria."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def secondary_rsa_private_key() -> rsa.RSAPrivateKey:
    """Clave privada RSA secundaria para pruebas de rotación JWKS."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def session_rsa_keys(
    tmp_path_factory: pytest.TempPathFactory,
    rsa_private_key: rsa.RSAPrivateKey,
    secondary_rsa_private_key: rsa.RSAPrivateKey,
) -> dict[str, Any]:
    """Par de claves RSA primario y secundario en directorio temporal aislado."""
    key_dir = tmp_path_factory.mktemp("ad_jwt_bridge_keys")
    priv1, pub1 = _write_keypair(key_dir, "primary", rsa_private_key)
    priv2, pub2 = _write_keypair(key_dir, "secondary", secondary_rsa_private_key)
    os.environ["PRIVATE_KEY_PATH"] = str(priv1)
    return {
        "dir": key_dir,
        "primary_private_path": priv1,
        "primary_public_path": pub1,
        "primary_key": rsa_private_key,
        "secondary_private_path": priv2,
        "secondary_public_path": pub2,
        "secondary_key": secondary_rsa_private_key,
    }


@pytest.fixture
def make_test_app(
    session_rsa_keys: dict[str, Any],
) -> Callable[..., FastAPI]:
    """Factoría aislada de aplicaciones FastAPI sin estado global compartido."""

    def _factory(
        *,
        settings_overrides: dict[str, Any] | None = None,
        keyring: JWTKeyring | None = None,
    ) -> FastAPI:
        base_kwargs: dict[str, Any] = {
            "APP_ENV": "qa_test",
            "PRIVATE_KEY_PATH": str(session_rsa_keys["primary_private_path"]),
            "JWT_ISSUER": "ad-jwt-bridge",
            "JWT_AUDIENCE": "test-audience",
            "SERVICE_CLIENT_ID": "fake-service-client",
            "SERVICE_CLIENT_SECRET": "fake-service-secret-1234567890",
            "ALLOWED_ORIGINS": "http://frontend-service.local",
            "RATE_LIMIT_MAX_ATTEMPTS": 50,
            "RATE_LIMIT_WINDOW_SECONDS": 60,
        }
        if settings_overrides:
            base_kwargs.update(settings_overrides)
        cfg = Settings(**base_kwargs)
        kr = keyring or JWTKeyring(private_key=session_rsa_keys["primary_key"])
        return create_app(settings=cfg, keyring=kr)

    return _factory


@pytest.fixture
def test_app(make_test_app: Callable[..., FastAPI]) -> Iterator[FastAPI]:
    """Instancia limpia de FastAPI por prueba."""
    application = make_test_app()
    yield application
    application.dependency_overrides.clear()


@pytest.fixture
def client(test_app: FastAPI) -> Iterator[TestClient]:
    """TestClient ejecutando el ciclo de vida lifespan completo."""
    with TestClient(test_app) as test_client:
        yield test_client
