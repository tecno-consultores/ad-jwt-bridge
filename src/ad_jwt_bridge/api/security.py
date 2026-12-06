# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Gestión criptográfica de claves RSA, emisión JWT RS256 y JWKS RFC 7638."""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


class KeyConfigurationError(RuntimeError):
    """Error lanzado cuando una clave RSA es inválida, vacía o incompatible."""


def int_to_base64url(value: int) -> str:
    """Codifica un entero no negativo en big-endian Base64URL sin padding '='."""
    if value < 0:
        raise ValueError("int_to_base64url requiere un entero no negativo.")
    if value == 0:
        return base64.urlsafe_b64encode(b"\x00").decode("ascii").rstrip("=")
    byte_length = (value.bit_length() + 7) // 8
    value_bytes = value.to_bytes(byte_length, byteorder="big")
    return base64.urlsafe_b64encode(value_bytes).decode("ascii").rstrip("=")


def compute_rsa_jwk_thumbprint(public_key: rsa.RSAPublicKey) -> str:
    """Calcula el thumbprint SHA-256 canónico RFC 7638 para usar como 'kid'."""
    numbers = public_key.public_numbers()
    canonical = json.dumps(
        {
            "e": int_to_base64url(numbers.e),
            "kty": "RSA",
            "n": int_to_base64url(numbers.n),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def rsa_public_key_to_jwk(public_key: rsa.RSAPublicKey) -> dict[str, str]:
    """Serializa una clave pública RSA en estructura JWK con kid RFC 7638."""
    numbers = public_key.public_numbers()
    return {
        "kty": "RSA",
        "kid": compute_rsa_jwk_thumbprint(public_key),
        "use": "sig",
        "alg": "RS256",
        "n": int_to_base64url(numbers.n),
        "e": int_to_base64url(numbers.e),
    }


def _read_nonempty_pem(path: Path, missing_msg: str) -> bytes:
    if not path.is_file():
        raise FileNotFoundError(missing_msg)
    raw = path.read_bytes()
    if not raw.strip():
        raise KeyConfigurationError(f"El archivo PEM en {path} está vacío (0 bytes).")
    return raw


def _load_rsa_private_key(path: Path) -> rsa.RSAPrivateKey:
    raw = _read_nonempty_pem(
        path,
        f"CRÍTICO: No se encontró la clave privada en {path}. "
        "Ejecuta './setup_certs.sh' antes de iniciar el Identity Broker.",
    )
    try:
        loaded = serialization.load_pem_private_key(raw, password=None)
    except (TypeError, ValueError) as exc:
        raise KeyConfigurationError(f"Clave privada PEM inválida en {path}: {exc}") from exc
    if not isinstance(loaded, rsa.RSAPrivateKey):
        raise KeyConfigurationError(
            f"La clave en {path} debe ser RSA (RS256); se recibió {type(loaded).__name__}."
        )
    return loaded


def _load_rsa_public_key(path: Path) -> rsa.RSAPublicKey:
    raw = _read_nonempty_pem(path, f"No se encontró la clave pública anterior en {path}.")
    try:
        loaded = serialization.load_pem_public_key(raw)
    except (TypeError, ValueError) as exc:
        raise KeyConfigurationError(f"Clave pública PEM inválida en {path}: {exc}") from exc
    if not isinstance(loaded, rsa.RSAPublicKey):
        raise KeyConfigurationError(
            f"La clave pública anterior en {path} debe ser RSA; se recibió {type(loaded).__name__}."
        )
    return loaded


@dataclass(frozen=True)
class TokenSigningOptions:
    """Opciones tipadas para emitir un token JWT."""

    expires_delta: timedelta
    issuer: str
    audience: str | None = None


class JWTKeyring:
    """Gestor de claves RSA para firma RS256 y publicación JWKS multi-clave."""

    def __init__(
        self,
        private_key: rsa.RSAPrivateKey,
        previous_public_key: rsa.RSAPublicKey | None = None,
    ) -> None:
        self._private_key = private_key
        active_jwk = rsa_public_key_to_jwk(private_key.public_key())
        self.active_kid: str = active_jwk["kid"]
        jwks_list: list[dict[str, str]] = [active_jwk]
        if previous_public_key is not None:
            prev_jwk = rsa_public_key_to_jwk(previous_public_key)
            if prev_jwk["kid"] != self.active_kid:
                jwks_list.append(prev_jwk)
        self._jwks_keys: tuple[dict[str, str], ...] = tuple(jwks_list)

    @classmethod
    def from_files(
        cls,
        private_key_path: Path,
        previous_public_key_path: Path | None = None,
    ) -> JWTKeyring:
        """Carga clave privada activa y clave pública anterior opcional desde disco."""
        private_key = _load_rsa_private_key(private_key_path)
        prev_pub = (
            _load_rsa_public_key(previous_public_key_path)
            if previous_public_key_path is not None
            else None
        )
        return cls(private_key=private_key, previous_public_key=prev_pub)

    def create_access_token(
        self,
        data: dict[str, Any],
        options: TokenSigningOptions,
    ) -> str:
        """Firma un JWT RS256 incluyendo claims estándar (iat, nbf, exp, jti, iss, aud)."""
        now = datetime.now(UTC)
        to_encode = data.copy()
        to_encode.update(
            {
                "iat": now,
                "nbf": now,
                "exp": now + options.expires_delta,
                "jti": str(uuid.uuid4()),
                "iss": options.issuer,
            }
        )
        if options.audience:
            to_encode["aud"] = options.audience
        return str(
            jwt.encode(
                to_encode,
                self._private_key,
                algorithm="RS256",
                headers={"kid": self.active_kid},
            )
        )

    def get_jwks(self) -> dict[str, list[dict[str, str]]]:
        """Retorna el conjunto JWKS inmutable listo para serialización."""
        return {"keys": [dict(entry) for entry in self._jwks_keys]}
