# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Pruebas unitarias y criptográficas para JWTKeyring, RFC 7638 kid y rotación sin downtime."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ad_jwt_bridge.api.security import (
    JWTKeyring,
    KeyConfigurationError,
    TokenSigningOptions,
    compute_rsa_jwk_thumbprint,
    int_to_base64url,
)


def test_int_to_base64url_handles_zero_large_int_and_rejects_negative() -> None:
    """Valida bordes matemáticos: 0 -> 'AA', exponente 65537 -> 'AQAB' y rechazo de negativos."""
    assert int_to_base64url(0) == "AA"
    assert int_to_base64url(65537) == "AQAB"
    assert "=" not in int_to_base64url((1 << 2047) + 12345)
    with pytest.raises(ValueError, match="no negativo"):
        int_to_base64url(-1)


def test_compute_rsa_jwk_thumbprint_matches_rfc7638(session_rsa_keys: dict[str, Any]) -> None:
    """Comprueba cálculo determinista RFC 7638 SHA-256 contra referencia independiente."""
    pub = session_rsa_keys["primary_key"].public_key()
    nums = pub.public_numbers()
    canonical = json.dumps(
        {"e": int_to_base64url(nums.e), "kty": "RSA", "n": int_to_base64url(nums.n)},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).decode("ascii").rstrip("=")
    )
    assert compute_rsa_jwk_thumbprint(pub) == expected


def test_keyring_from_files_error_handling(tmp_path: Path) -> None:
    """Valida errores claros ante claves faltantes, vacías (0B), corruptas o no-RSA (ECDSA)."""
    with pytest.raises(FileNotFoundError, match="setup_certs.sh"):
        JWTKeyring.from_files(tmp_path / "missing.pem")

    empty_file = tmp_path / "empty.pem"
    empty_file.write_bytes(b"   \n")
    with pytest.raises(KeyConfigurationError, match="vacío"):
        JWTKeyring.from_files(empty_file)

    corrupt_file = tmp_path / "corrupt.pem"
    corrupt_file.write_text("not-a-valid-pem", encoding="utf-8")
    with pytest.raises(KeyConfigurationError, match="inválida"):
        JWTKeyring.from_files(corrupt_file)

    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_priv_file = tmp_path / "ec_private.pem"
    ec_priv_file.write_bytes(
        ec_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    with pytest.raises(KeyConfigurationError, match="debe ser RSA"):
        JWTKeyring.from_files(ec_priv_file)

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_priv_file = tmp_path / "rsa_private.pem"
    rsa_priv_file.write_bytes(
        rsa_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    with pytest.raises(FileNotFoundError, match="clave pública anterior"):
        JWTKeyring.from_files(rsa_priv_file, tmp_path / "missing_prev.pem")

    bad_prev = tmp_path / "bad_prev.pem"
    bad_prev.write_text("corrupt-pub", encoding="utf-8")
    with pytest.raises(KeyConfigurationError, match="Clave pública PEM inválida"):
        JWTKeyring.from_files(rsa_priv_file, bad_prev)

    ec_pub_file = tmp_path / "ec_pub.pem"
    ec_pub_file.write_bytes(
        ec_priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    with pytest.raises(KeyConfigurationError, match="debe ser RSA"):
        JWTKeyring.from_files(rsa_priv_file, ec_pub_file)


def test_keyring_signing_jwks_verification_and_zero_downtime_rotation(
    session_rsa_keys: dict[str, Any],
) -> None:
    """Verifica firma RS256 real, rotación multi-clave en JWKS y rechazo de alteración."""
    ring_v1 = JWTKeyring.from_files(session_rsa_keys["primary_private_path"])
    opts = TokenSigningOptions(
        expires_delta=timedelta(minutes=30),
        issuer="ad-jwt-bridge",
        audience="my-api",
    )
    caller_payload: dict[str, Any] = {"sub": "alice", "type": "user", "roles": ["Admins"]}
    token_v1 = ring_v1.create_access_token(caller_payload, opts)
    assert "exp" not in caller_payload

    # Deduplicación cuando previous_public_key coincide con la clave activa
    ring_dedup = JWTKeyring.from_files(
        session_rsa_keys["primary_private_path"],
        session_rsa_keys["primary_public_path"],
    )
    assert len(ring_dedup.get_jwks()["keys"]) == 1

    # Rotación: nueva clave activa (secondary) + clave pública anterior (primary)
    ring_v2 = JWTKeyring.from_files(
        session_rsa_keys["secondary_private_path"],
        session_rsa_keys["primary_public_path"],
    )
    jwks_v2 = ring_v2.get_jwks()
    assert len(jwks_v2["keys"]) == 2
    assert ring_v2.active_kid != ring_v1.active_kid

    token_v2 = ring_v2.create_access_token({"sub": "bob", "type": "service"}, opts)
    jwk_set = jwt.PyJWKSet.from_dict(jwks_v2)

    for tok, expected_sub in ((token_v1, "alice"), (token_v2, "bob")):
        hdr = jwt.get_unverified_header(tok)
        decoded = jwt.decode(
            tok,
            jwk_set[hdr["kid"]].key,
            algorithms=["RS256"],
            issuer="ad-jwt-bridge",
            audience="my-api",
            options={"require": ["exp", "iat", "nbf", "jti", "iss", "sub", "aud"]},
        )
        assert decoded["sub"] == expected_sub

    # Sin audiencia
    token_no_aud = ring_v2.create_access_token(
        {"sub": "noaud"},
        TokenSigningOptions(
            expires_delta=timedelta(minutes=5), issuer="ad-jwt-bridge", audience=None
        ),
    )
    decoded_no_aud = jwt.decode(
        token_no_aud,
        jwk_set[ring_v2.active_kid].key,
        algorithms=["RS256"],
        issuer="ad-jwt-bridge",
    )
    assert "aud" not in decoded_no_aud

    # Firma manipulada -> InvalidSignatureError
    parts = token_v2.split(".")
    tampered = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(
            tampered,
            jwk_set[ring_v2.active_kid].key,
            algorithms=["RS256"],
            issuer="ad-jwt-bridge",
            audience="my-api",
        )
