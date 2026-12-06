# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Pruebas unitarias para core: Settings, logging JSON, métricas RED y rate limiter."""

from __future__ import annotations

import json
import logging

import pytest
from pydantic import ValidationError

from ad_jwt_bridge.core.config import Settings
from ad_jwt_bridge.core.logging_utils import (
    JsonLogFormatter,
    configure_logging,
    sanitize_log_value,
)
from ad_jwt_bridge.core.metrics import MetricsRegistry
from ad_jwt_bridge.core.rate_limit import SlidingWindowRateLimiter


def test_settings_fail_closed_and_optional_normalization() -> None:
    """Sin credenciales de servicio configuradas, resolve_service_clients retorna vacío."""
    cfg = Settings(
        AD_CA_CERT_PATH="   ",
        PREVIOUS_PUBLIC_KEY_PATH="",
        JWT_AUDIENCE=" ",
        SERVICE_CLIENT_ID="",
        SERVICE_CLIENT_SECRET="   ",
        SERVICE_CLIENTS_JSON="",
    )
    assert cfg.AD_CA_CERT_PATH is None
    assert cfg.PREVIOUS_PUBLIC_KEY_PATH is None
    assert cfg.JWT_AUDIENCE is None
    assert cfg.resolve_service_clients() == {}


def test_settings_resolves_single_and_multi_service_clients() -> None:
    """Soporta cliente único simple y múltiples clientes en SERVICE_CLIENTS_JSON."""
    multi = {
        "billing-api": {
            "secret": "fake-billing-secret-123456",
            "roles": ["billing:read", "billing:write"],
            "audience": "billing-aud",
        }
    }
    cfg = Settings(
        SERVICE_CLIENT_ID="legacy-client",
        SERVICE_CLIENT_SECRET="fake-legacy-secret-123456",
        SERVICE_CLIENTS_JSON=json.dumps(multi),
        JWT_AUDIENCE="default-aud",
    )
    resolved = cfg.resolve_service_clients()
    assert set(resolved.keys()) == {"legacy-client", "billing-api"}
    assert resolved["legacy-client"].roles == ("internal",)
    assert resolved["legacy-client"].audience == "default-aud"
    assert resolved["billing-api"].roles == ("billing:read", "billing:write")
    assert resolved["billing-api"].audience == "billing-aud"


def test_settings_rejects_invalid_service_clients_json() -> None:
    """Rechaza JSON malformado, no-objeto o secretos vacíos en SERVICE_CLIENTS_JSON."""
    with pytest.raises(ValueError, match="JSON inválido"):
        Settings(SERVICE_CLIENTS_JSON="{invalid-json").resolve_service_clients()
    with pytest.raises(ValueError, match="objeto JSON"):
        Settings(SERVICE_CLIENTS_JSON='["list"]').resolve_service_clients()
    with pytest.raises(ValidationError):
        Settings(SERVICE_CLIENTS_JSON='{"svc": {"secret": ""}}').resolve_service_clients()


def test_settings_validates_url_timeout_cors_and_docs_flag() -> None:
    """Valida esquema LDAP/LDAPS, rangos de AD_TIMEOUT, prohibición de '*' en CORS y APP_ENV."""
    with pytest.raises(ValidationError):
        Settings(AD_URL="http://invalid.local:389")
    with pytest.raises(ValidationError):
        Settings(AD_TIMEOUT=0)
    with pytest.raises(ValidationError):
        Settings(AD_TIMEOUT=-3)

    with pytest.raises(ValueError, match="ALLOWED_ORIGINS"):
        _ = Settings(ALLOWED_ORIGINS="http://ok.local, *").allowed_origins_list

    assert Settings(ALLOWED_ORIGINS="http://a.local, https://b.local").allowed_origins_list == [
        "http://a.local",
        "https://b.local",
    ]
    assert Settings(APP_ENV="development").is_docs_enabled is True
    assert Settings(APP_ENV="qa_test").is_docs_enabled is False
    assert Settings(APP_ENV="production").is_docs_enabled is False


def test_sanitize_log_value_and_json_formatter() -> None:
    """Previene Log Injection (CWE-117) y genera JSON válido con timestamp UTC."""
    sanitized = sanitize_log_value("admin\r\nFAKE=1\x00tail")
    assert "\n" not in sanitized
    assert "\r" not in sanitized
    assert "\x00" not in sanitized

    truncated = sanitize_log_value("x" * 300)
    assert truncated.endswith("...")
    assert len(truncated) == 259

    configure_logging("DEBUG")
    configure_logging("INFO")
    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="ad_jwt_bridge.test",
        level=logging.WARNING,
        pathname=__file__,
        lineno=1,
        msg="Fallo para %s",
        args=("eve\nforged",),
        exc_info=None,
    )
    record.structured = {"event": "auth_fail\r\n", "ip": "127.0.0.1"}
    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "WARNING"
    assert "\n" not in parsed["message"]
    assert parsed["event"] == "auth_fail"


def test_metrics_registry_renders_prometheus_format() -> None:
    """Renderiza métricas RED (HTTP, auth y latencia AD) en texto Prometheus válido."""
    registry = MetricsRegistry()
    registry.observe_http("POST", "/token", 200)
    registry.observe_http("POST", "/token", 200)
    registry.observe_auth("password", "success")
    registry.observe_ad_duration(0.25)
    registry.observe_ad_duration(-1.0)

    rendered = registry.render_prometheus()
    assert 'http_requests_total{method="POST",path="/token",status="200"} 2' in rendered
    assert 'auth_attempts_total{grant_type="password",outcome="success"} 1' in rendered
    assert "ad_auth_duration_seconds_count 2" in rendered
    assert "ad_auth_duration_seconds_sum 0.250000" in rendered


def test_sliding_window_rate_limiter_enforces_and_prunes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verifica ventana deslizante, Retry-After, reset, validación y poda de claves expiradas."""
    with pytest.raises(ValueError, match=">= 1"):
        SlidingWindowRateLimiter(max_attempts=0, window_seconds=10)

    now = [100.0]
    limiter = SlidingWindowRateLimiter(max_attempts=2, window_seconds=10, clock=lambda: now[0])
    assert limiter.check_and_record("ip:1.2.3.4") == (True, 0)
    now[0] = 102.0
    assert limiter.check_and_record("ip:1.2.3.4") == (True, 0)
    now[0] = 103.0
    assert limiter.check_and_record("ip:1.2.3.4") == (False, 7)
    now[0] = 111.0
    assert limiter.check_and_record("ip:1.2.3.4") == (True, 0)
    limiter.reset()
    assert limiter.check_and_record("ip:1.2.3.4") == (True, 0)

    monkeypatch.setattr("ad_jwt_bridge.core.rate_limit._MAX_TRACKED_KEYS", 2)
    now_prune = [10.0]
    pruner = SlidingWindowRateLimiter(max_attempts=2, window_seconds=5, clock=lambda: now_prune[0])
    pruner.check_and_record("k1")
    pruner.check_and_record("k2")
    now_prune[0] = 20.0
    assert pruner.check_and_record("k3") == (True, 0)
