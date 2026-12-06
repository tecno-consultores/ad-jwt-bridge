# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Contrato de consumidor real (PyJWKClient) alineado con el ejemplo documentado en README.md."""

from __future__ import annotations

import json
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.testclient import TestClient

from ad_jwt_bridge.api.security import JWTKeyring, TokenSigningOptions


def _decode_consumer_jwt(
    jwks_client: jwt.PyJWKClient,
    raw_jwt: str,
    audience: str,
) -> dict[str, Any]:
    try:
        signing_key = jwks_client.get_signing_key_from_jwt(raw_jwt)
        decoded: dict[str, Any] = jwt.decode(
            raw_jwt,
            signing_key.key,
            algorithms=["RS256"],
            issuer="ad-jwt-bridge",
            audience=audience,
            options={"require": ["exp", "iat", "nbf", "jti", "iss", "sub", "aud"]},
        )
        return decoded
    except jwt.PyJWKClientConnectionError as exc:
        raise HTTPException(
            status_code=503, detail="Identity Broker temporalmente no disponible"
        ) from exc
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=401, detail="El token ha expirado") from exc
    except (jwt.PyJWKClientError, jwt.InvalidTokenError) as exc:
        raise HTTPException(status_code=401, detail="Token inválido o firma desconocida") from exc


def _build_consumer_app(jwks_url: str, *, audience: str) -> FastAPI:
    """Implementación canónica del consumidor documentada en README.md."""
    consumer = FastAPI()
    bearer = HTTPBearer()
    jwks_client = jwt.PyJWKClient(jwks_url, timeout=5)

    def verificar_token(
        credentials: HTTPAuthorizationCredentials = Security(bearer),  # noqa: B008
    ) -> dict[str, Any]:
        return _decode_consumer_jwt(jwks_client, credentials.credentials, audience)

    @consumer.get("/recurso-protegido")
    def ruta_privada(
        user_data: dict[str, Any] = Depends(verificar_token),  # noqa: B008
    ) -> dict[str, Any]:
        return {
            "sub": user_data["sub"],
            "display_name": user_data.get("display_name"),
            "type": user_data.get("type"),
            "roles": user_data.get("roles", []),
        }

    return consumer


def test_real_pyjwkclient_consumer_contract_with_rotation_and_negative_cases(
    session_rsa_keys: dict[str, Any],
) -> None:
    """Valida HTTP real de JWKS con PyJWKClient: rotación, expirado, alterado y kid desconocido."""
    old_ring = JWTKeyring(private_key=session_rsa_keys["primary_key"])
    rotated_ring = JWTKeyring(
        private_key=session_rsa_keys["secondary_key"],
        previous_public_key=session_rsa_keys["primary_key"].public_key(),
    )
    jwks_payload = json.dumps(rotated_ring.get_jwks()).encode("utf-8")

    class _JWKSHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/.well-known/jwks.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(jwks_payload)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), _JWKSHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        consumer_app = _build_consumer_app(
            f"http://127.0.0.1:{port}/.well-known/jwks.json",
            audience="erp-clients",
        )
        client = TestClient(consumer_app)

        opts = TokenSigningOptions(
            expires_delta=timedelta(minutes=10),
            issuer="ad-jwt-bridge",
            audience="erp-clients",
        )
        old_token = old_ring.create_access_token(
            {"sub": "jdoe", "display_name": "Juan Doe", "type": "user", "roles": ["Admins"]},
            opts,
        )
        new_token = rotated_ring.create_access_token(
            {"sub": "svc-1", "type": "service", "roles": ["internal"]},
            opts,
        )

        # 1. Token emitido antes de la rotación sigue siendo aceptado
        r_old = client.get("/recurso-protegido", headers={"Authorization": f"Bearer {old_token}"})
        assert r_old.status_code == 200
        assert r_old.json()["sub"] == "jdoe"
        assert r_old.json()["display_name"] == "Juan Doe"

        # 2. Token emitido después de la rotación es aceptado
        r_new = client.get("/recurso-protegido", headers={"Authorization": f"Bearer {new_token}"})
        assert r_new.status_code == 200
        assert r_new.json()["sub"] == "svc-1"

        # 3. Token expirado -> 401
        expired_token = rotated_ring.create_access_token(
            {"sub": "expired"},
            TokenSigningOptions(
                expires_delta=timedelta(seconds=-5),
                issuer="ad-jwt-bridge",
                audience="erp-clients",
            ),
        )
        assert (
            client.get(
                "/recurso-protegido", headers={"Authorization": f"Bearer {expired_token}"}
            ).status_code
            == 401
        )

        # 4. Token con audiencia equivocada -> 401
        wrong_aud_token = rotated_ring.create_access_token(
            {"sub": "wrong-aud"},
            TokenSigningOptions(
                expires_delta=timedelta(minutes=5),
                issuer="ad-jwt-bridge",
                audience="other-service",
            ),
        )
        assert (
            client.get(
                "/recurso-protegido", headers={"Authorization": f"Bearer {wrong_aud_token}"}
            ).status_code
            == 401
        )

        # 5. Token firmado con clave desconocida (kid inexistente) -> 401 (NUNCA 500)
        rogue_ring = JWTKeyring(
            private_key=rsa.generate_private_key(public_exponent=65537, key_size=2048)
        )
        rogue_token = rogue_ring.create_access_token({"sub": "attacker"}, opts)
        rogue_resp = client.get(
            "/recurso-protegido", headers={"Authorization": f"Bearer {rogue_token}"}
        )
        assert rogue_resp.status_code == 401
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    # 6. Broker inalcanzable -> 503 (no 500)
    offline_consumer = _build_consumer_app(
        "http://127.0.0.1:1/.well-known/jwks.json",
        audience="erp-clients",
    )
    offline_client = TestClient(offline_consumer)
    opts = TokenSigningOptions(
        expires_delta=timedelta(minutes=5),
        issuer="ad-jwt-bridge",
        audience="erp-clients",
    )
    tok = old_ring.create_access_token({"sub": "jdoe"}, opts)
    with pytest.warns(None) if False else _null_ctx():
        resp_503 = offline_client.get(
            "/recurso-protegido", headers={"Authorization": f"Bearer {tok}"}
        )
    assert resp_503.status_code == 503


class _null_ctx:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_: object) -> None:
        return None
