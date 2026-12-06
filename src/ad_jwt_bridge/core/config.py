# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Configuración tipada y validación fail-closed vía Pydantic Settings."""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ServiceClientConfig(BaseModel):
    """Configuración inmutable de un cliente Service-to-Service."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    secret: str = Field(min_length=1)
    roles: tuple[str, ...] = ("internal",)
    audience: str | None = None


def _normalize_optional_str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _parse_clients_json(raw_json: str) -> dict[str, ServiceClientConfig]:
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"SERVICE_CLIENTS_JSON contiene JSON inválido: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("SERVICE_CLIENTS_JSON debe ser un objeto JSON {client_id: {secret, ...}}.")
    return {
        str(cid).strip(): ServiceClientConfig.model_validate(cfg)
        for cid, cfg in parsed.items()
        if str(cid).strip()
    }


class Settings(BaseSettings):
    """Parámetros de ejecución validados al arranque (sin secretos por defecto)."""

    model_config = SettingsConfigDict(extra="ignore", case_sensitive=True)

    APP_ENV: Literal["development", "qa_test", "production"] = "development"
    LOG_LEVEL: str = "INFO"

    AD_URL: str = "ldap://127.0.0.1:389"
    AD_DOMAIN: str = "dominio.local"
    AD_SEARCH_BASE: str = "dc=dominio,dc=local"
    AD_TIMEOUT: int = Field(default=5, ge=1, le=60)
    AD_TLS_VERIFY: bool = True
    AD_CA_CERT_PATH: str | None = None
    AD_TLS_ALLOW_INSECURE_LEGACY: bool = False

    PRIVATE_KEY_PATH: str = "/app/certs/private_key.pem"
    PREVIOUS_PUBLIC_KEY_PATH: str | None = None
    JWT_ISSUER: str = "ad-jwt-bridge"
    JWT_AUDIENCE: str | None = "ad-jwt-bridge-clients"
    USER_TOKEN_EXPIRE_MINUTES: int = Field(default=60, ge=1, le=1440)
    SERVICE_TOKEN_EXPIRE_MINUTES: int = Field(default=120, ge=1, le=1440)

    ALLOWED_ORIGINS: str = ""
    RATE_LIMIT_MAX_ATTEMPTS: int = Field(default=10, ge=1, le=10000)
    RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, ge=1, le=3600)

    SERVICE_CLIENT_ID: str | None = None
    SERVICE_CLIENT_SECRET: str | None = None
    SERVICE_CLIENTS_JSON: str | None = None

    @field_validator("AD_URL")
    @classmethod
    def _validate_ad_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.lower().startswith(("ldap://", "ldaps://")):
            raise ValueError("AD_URL debe iniciar con 'ldap://' o 'ldaps://'.")
        return cleaned

    @field_validator(
        "AD_CA_CERT_PATH",
        "PREVIOUS_PUBLIC_KEY_PATH",
        "JWT_AUDIENCE",
        "SERVICE_CLIENT_ID",
        "SERVICE_CLIENT_SECRET",
        "SERVICE_CLIENTS_JSON",
        mode="before",
    )
    @classmethod
    def _strip_empty_optionals(cls, value: str | None) -> str | None:
        return _normalize_optional_str(value)

    @property
    def is_docs_enabled(self) -> bool:
        """Swagger/OpenAPI habilitado únicamente en entorno development."""
        return self.APP_ENV == "development"

    @property
    def allowed_origins_list(self) -> list[str]:
        """Lista explícita de orígenes CORS (rechaza wildcard '*' por seguridad)."""
        origins = [item.strip() for item in self.ALLOWED_ORIGINS.split(",") if item.strip()]
        if "*" in origins:
            raise ValueError("ALLOWED_ORIGINS no puede contener '*' cuando hay credenciales CORS.")
        return origins

    def resolve_service_clients(self) -> dict[str, ServiceClientConfig]:
        """Construye el mapa fail-closed de clientes Service-to-Service."""
        clients: dict[str, ServiceClientConfig] = {}
        if self.SERVICE_CLIENT_ID and self.SERVICE_CLIENT_SECRET:
            svc_val = self.SERVICE_CLIENT_SECRET
            clients[self.SERVICE_CLIENT_ID] = ServiceClientConfig(
                secret=svc_val,
                roles=("internal",),
                audience=self.JWT_AUDIENCE,
            )
        if self.SERVICE_CLIENTS_JSON:
            clients.update(_parse_clients_json(self.SERVICE_CLIENTS_JSON))
        return clients
