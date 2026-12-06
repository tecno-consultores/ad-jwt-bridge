# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Esquemas Pydantic estrictos (extra='forbid') para la API de AD JWT Bridge."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class TokenResponse(BaseModel):
    """Respuesta exitosa OAuth2 de emisión de token JWT."""

    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_in: int = Field(ge=1)


class OAuthErrorResponse(BaseModel):
    """Error OAuth2 RFC 6749 §5.2 compatible con consumidores FastAPI (detail)."""

    model_config = ConfigDict(extra="forbid")

    error: str
    error_description: str
    detail: str


class JWKModel(BaseModel):
    """Clave pública RSA en formato JSON Web Key (RFC 7517)."""

    model_config = ConfigDict(extra="forbid")

    kty: Literal["RSA"] = "RSA"
    kid: str
    use: Literal["sig"] = "sig"
    alg: Literal["RS256"] = "RS256"
    n: str
    e: str


class JWKSResponse(BaseModel):
    """Conjunto de claves públicas JWKS."""

    model_config = ConfigDict(extra="forbid")

    keys: list[JWKModel]


class HealthResponse(BaseModel):
    """Respuesta de liveness /health."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["healthy"] = "healthy"
    service: str = "ad-jwt-bridge"
    version: str


class ReadyResponse(BaseModel):
    """Respuesta de readiness /ready."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ready", "degraded"]
    jwks_keys_loaded: int = Field(ge=0)
    active_kid: str
