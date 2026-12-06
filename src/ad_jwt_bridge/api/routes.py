# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Rutas HTTP FastAPI, middleware OSHP/CORS/RED y emisión OAuth2/JWT."""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, Form, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from ad_jwt_bridge import __version__
from ad_jwt_bridge.api.schemas import (
    HealthResponse,
    JWKSResponse,
    OAuthErrorResponse,
    ReadyResponse,
    TokenResponse,
)
from ad_jwt_bridge.api.security import JWTKeyring, TokenSigningOptions
from ad_jwt_bridge.core.config import ServiceClientConfig, Settings
from ad_jwt_bridge.core.logging_utils import configure_logging, sanitize_log_value
from ad_jwt_bridge.core.metrics import MetricsRegistry
from ad_jwt_bridge.core.rate_limit import SlidingWindowRateLimiter
from ad_jwt_bridge.ldap_service.client import ADClient, ADClientConfig, ADConnectionError

logger = logging.getLogger("ad_jwt_bridge.api")

_NO_STORE_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}
_PROD_422_DETAIL = "Los datos proporcionados no cumplen con los requisitos de validación."

router = APIRouter()


@dataclass(frozen=True)
class BrokerAuthForm:
    """Formulario OAuth2 de entrada para POST /token."""

    grant_type: str
    username: str | None = None
    password: str | None = None
    client_id: str | None = None
    client_secret: str | None = None


def parse_auth_form(
    grant_type: str = Form(...),
    username: str | None = Form(None),
    password: str | None = Form(None),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
) -> BrokerAuthForm:
    """Dependencia FastAPI que construye el DTO inmutable del formulario OAuth2."""
    return BrokerAuthForm(
        grant_type=grant_type.strip(),
        username=username,
        password=password,
        client_id=client_id,
        client_secret=client_secret,
    )


def build_ad_client(settings: Settings) -> ADClient:
    """Instancia un ADClient a partir de la configuración validada."""
    return ADClient(
        ADClientConfig(
            server_uri=settings.AD_URL,
            domain=settings.AD_DOMAIN,
            search_base=settings.AD_SEARCH_BASE,
            timeout=settings.AD_TIMEOUT,
            tls_verify=settings.AD_TLS_VERIFY,
            ca_cert_path=settings.AD_CA_CERT_PATH,
            tls_allow_insecure_legacy=settings.AD_TLS_ALLOW_INSECURE_LEGACY,
        )
    )


def get_ad_client(request: Request) -> ADClient:
    """Dependencia reemplazable en pruebas que entrega un ADClient configurado."""
    app_settings: Settings = request.app.state.settings
    return build_ad_client(app_settings)


def _resolve_ad_client(request: Request) -> ADClient:
    override = request.app.dependency_overrides.get(get_ad_client)
    if override is not None:
        return override()  # type: ignore[no-any-return]
    return get_ad_client(request)


def _oauth_error_response(
    status_code: int,
    error: str,
    description: str,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    headers = dict(_NO_STORE_HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    body = OAuthErrorResponse(error=error, error_description=description, detail=description)
    return JSONResponse(status_code=status_code, content=body.model_dump(), headers=headers)


def _apply_oshp_headers(request: Request, response: Response, app_env: str) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    is_dev_docs = app_env == "development" and request.url.path in {"/docs", "/redoc"}
    if not is_dev_docs:
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'"
        )
    if app_env == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"


def _client_ip(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "unknown"


def _verify_service_client(
    clients: dict[str, ServiceClientConfig],
    client_id: str | None,
    client_secret: str | None,
) -> ServiceClientConfig | None:
    if not client_id or not client_secret:
        return None
    spec = clients.get(client_id)
    if spec is None:
        return None
    if not secrets.compare_digest(client_secret.encode("utf-8"), spec.secret.encode("utf-8")):
        return None
    return spec


def _handle_client_credentials(request: Request, form_data: BrokerAuthForm) -> JSONResponse:
    app_settings: Settings = request.app.state.settings
    metrics: MetricsRegistry = request.app.state.metrics
    clients: dict[str, ServiceClientConfig] = request.app.state.service_clients
    spec = _verify_service_client(clients, form_data.client_id, form_data.client_secret)
    if spec is None:
        metrics.observe_auth("client_credentials", "invalid")
        return _oauth_error_response(
            status.HTTP_401_UNAUTHORIZED,
            "invalid_client",
            "Credenciales de servicio inválidas.",
            {"WWW-Authenticate": 'Basic realm="ad-jwt-bridge"'},
        )
    expires_seconds = app_settings.SERVICE_TOKEN_EXPIRE_MINUTES * 60
    keyring: JWTKeyring = request.app.state.keyring
    token = keyring.create_access_token(
        data={
            "sub": form_data.client_id,
            "type": "service",
            "roles": list(spec.roles),
        },
        options=TokenSigningOptions(
            expires_delta=timedelta(seconds=expires_seconds),
            issuer=app_settings.JWT_ISSUER,
            audience=spec.audience or app_settings.JWT_AUDIENCE,
        ),
    )
    metrics.observe_auth("client_credentials", "success")
    payload = TokenResponse(access_token=token, expires_in=expires_seconds)
    return JSONResponse(content=payload.model_dump(), headers=_NO_STORE_HEADERS)


def _check_rate_limit_or_429(
    request: Request,
    bucket_key: str,
    grant_type: str,
    message: str,
) -> JSONResponse | None:
    limiter: SlidingWindowRateLimiter = request.app.state.rate_limiter
    allowed, retry_after = limiter.check_and_record(bucket_key)
    if allowed:
        return None
    request.app.state.metrics.observe_auth(grant_type, "rate_limited")
    return _oauth_error_response(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        message,
        {"Retry-After": str(retry_after)},
    )


def _extract_password_creds(form_data: BrokerAuthForm) -> tuple[str, str] | None:
    username = (form_data.username or "").strip()
    raw_pwd = form_data.password or ""
    if not username or not raw_pwd:
        return None
    return username, raw_pwd


async def _handle_password_grant(
    request: Request,
    form_data: BrokerAuthForm,
    ad_client: ADClient,
) -> JSONResponse:
    creds = _extract_password_creds(form_data)
    if creds is None:
        request.app.state.metrics.observe_auth("password", "invalid_request")
        return _oauth_error_response(
            status.HTTP_400_BAD_REQUEST,
            "invalid_request",
            "Falta usuario o contraseña.",
        )
    username, raw_pwd = creds
    throttled = _check_rate_limit_or_429(
        request,
        f"user:{username.lower()}",
        "password",
        "Demasiados intentos de autenticación; intenta más tarde.",
    )
    if throttled is not None:
        return throttled
    return await _authenticate_user_and_sign(request, ad_client, username, raw_pwd)


async def _authenticate_user_and_sign(
    request: Request,
    ad_client: ADClient,
    username: str,
    password: str,
) -> JSONResponse:
    app_settings: Settings = request.app.state.settings
    metrics: MetricsRegistry = request.app.state.metrics
    started = time.monotonic()
    try:
        user_info = await asyncio.to_thread(
            ad_client.authenticate_and_get_groups, username, password
        )
    except ADConnectionError:
        metrics.observe_ad_duration(time.monotonic() - started)
        metrics.observe_auth("password", "ad_error")
        return _oauth_error_response(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "Servicio Active Directory temporalmente no disponible.",
        )
    metrics.observe_ad_duration(time.monotonic() - started)
    if user_info is None:
        metrics.observe_auth("password", "invalid")
        return _oauth_error_response(
            status.HTTP_401_UNAUTHORIZED,
            "invalid_grant",
            "Credenciales de usuario inválidas.",
            {"WWW-Authenticate": "Bearer"},
        )
    expires_seconds = app_settings.USER_TOKEN_EXPIRE_MINUTES * 60
    keyring: JWTKeyring = request.app.state.keyring
    token = keyring.create_access_token(
        data={
            "sub": user_info.username,
            "display_name": user_info.display_name,
            "type": "user",
            "roles": list(user_info.groups),
        },
        options=TokenSigningOptions(
            expires_delta=timedelta(seconds=expires_seconds),
            issuer=app_settings.JWT_ISSUER,
            audience=app_settings.JWT_AUDIENCE,
        ),
    )
    metrics.observe_auth("password", "success")
    payload = TokenResponse(access_token=token, expires_in=expires_seconds)
    return JSONResponse(content=payload.model_dump(), headers=_NO_STORE_HEADERS)


@router.get("/health", tags=["Operations"], response_model=HealthResponse)
async def health_endpoint() -> HealthResponse:
    """Endpoint de liveness para Docker/orquestadores."""
    return HealthResponse(version=__version__)


@router.get("/ready", tags=["Operations"], response_model=ReadyResponse)
async def ready_endpoint(request: Request) -> JSONResponse:
    """Endpoint de readiness verificando que el keyring RSA está cargado."""
    keyring: JWTKeyring | None = getattr(request.app.state, "keyring", None)
    if keyring is None:
        degraded = ReadyResponse(status="degraded", jwks_keys_loaded=0, active_kid="")
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=degraded.model_dump(),
        )
    jwks = keyring.get_jwks()
    ready = ReadyResponse(
        status="ready",
        jwks_keys_loaded=len(jwks["keys"]),
        active_kid=keyring.active_kid,
    )
    return JSONResponse(content=ready.model_dump())


@router.get("/metrics", tags=["Operations"])
async def metrics_endpoint(request: Request) -> PlainTextResponse:
    """Expone telemetría RED en formato texto Prometheus."""
    metrics: MetricsRegistry = request.app.state.metrics
    return PlainTextResponse(
        metrics.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@router.get("/.well-known/jwks.json", tags=["Public"], response_model=JWKSResponse)
async def jwks_endpoint(request: Request) -> JSONResponse:
    """Expone el conjunto de claves públicas RSA (JWKS) con kid RFC 7638."""
    keyring: JWTKeyring = request.app.state.keyring
    return JSONResponse(
        content=keyring.get_jwks(),
        headers={"Cache-Control": "public, max-age=300"},
    )


@router.post(
    "/token",
    tags=["Auth"],
    response_model=TokenResponse,
    responses={
        400: {"model": OAuthErrorResponse},
        401: {"model": OAuthErrorResponse},
        429: {"model": OAuthErrorResponse},
        503: {"model": OAuthErrorResponse},
    },
)
async def token_endpoint(
    request: Request,
    form_data: BrokerAuthForm = Depends(parse_auth_form),
) -> JSONResponse:
    """Emite JWT RS256 para grant_type=password (AD) o grant_type=client_credentials."""
    limiter: SlidingWindowRateLimiter = request.app.state.rate_limiter
    allowed, retry_after = limiter.check_and_record(f"ip:{_client_ip(request)}")
    if not allowed:
        request.app.state.metrics.observe_auth(form_data.grant_type, "rate_limited")
        return _oauth_error_response(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "Límite de peticiones excedido; intenta más tarde.",
            {"Retry-After": str(retry_after)},
        )
    if form_data.grant_type == "client_credentials":
        return _handle_client_credentials(request, form_data)
    if form_data.grant_type == "password":
        return await _handle_password_grant(request, form_data, _resolve_ad_client(request))
    request.app.state.metrics.observe_auth(form_data.grant_type, "unsupported")
    return _oauth_error_response(
        status.HTTP_400_BAD_REQUEST,
        "unsupported_grant_type",
        "Grant type no soportado.",
    )


async def _oshp_and_metrics_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    response = await call_next(request)
    app_settings: Settings = request.app.state.settings
    _apply_oshp_headers(request, response, app_settings.APP_ENV)
    request.app.state.metrics.observe_http(request.method, request.url.path, response.status_code)
    return response


async def _validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    app_settings: Settings = request.app.state.settings
    logger.warning(
        "Error de validación en %s: %s",
        sanitize_log_value(request.url.path),
        sanitize_log_value(exc.errors()),
    )
    if app_settings.APP_ENV == "production":
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": _PROD_422_DETAIL},
        )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": exc.errors()},
    )


def _load_keyring_from_settings(cfg: Settings) -> JWTKeyring:
    prev_path = Path(cfg.PREVIOUS_PUBLIC_KEY_PATH) if cfg.PREVIOUS_PUBLIC_KEY_PATH else None
    return JWTKeyring.from_files(Path(cfg.PRIVATE_KEY_PATH), prev_path)


def _build_lifespan(cfg: Settings) -> Callable[[FastAPI], AsyncIterator[None]]:
    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        if application.state.keyring is None:
            application.state.keyring = _load_keyring_from_settings(cfg)
        logger.info("AD JWT Bridge v%s iniciado (env=%s)", __version__, cfg.APP_ENV)
        yield

    return lifespan  # type: ignore[return-value]


def _instantiate_fastapi(cfg: Settings) -> FastAPI:
    _docs_enabled = cfg.is_docs_enabled
    return FastAPI(
        title="AD JWT Bridge",
        version=__version__,
        docs_url="/docs" if _docs_enabled else None,
        redoc_url="/redoc" if _docs_enabled else None,
        openapi_url="/openapi.json" if _docs_enabled else None,
        lifespan=_build_lifespan(cfg),  # type: ignore[arg-type]
    )


def _attach_cors(application: FastAPI, origins: list[str]) -> None:
    if origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )


def create_app(
    settings: Settings | None = None,
    keyring: JWTKeyring | None = None,
) -> FastAPI:
    """Factoría principal de la aplicación FastAPI (sin efectos secundarios al importar)."""
    cfg = settings or Settings()
    configure_logging(cfg.LOG_LEVEL)
    application = _instantiate_fastapi(cfg)
    application.state.settings = cfg
    application.state.keyring = keyring
    application.state.service_clients = cfg.resolve_service_clients()
    application.state.metrics = MetricsRegistry()
    application.state.rate_limiter = SlidingWindowRateLimiter(
        max_attempts=cfg.RATE_LIMIT_MAX_ATTEMPTS,
        window_seconds=cfg.RATE_LIMIT_WINDOW_SECONDS,
    )
    _attach_cors(application, cfg.allowed_origins_list)
    application.middleware("http")(_oshp_and_metrics_middleware)
    application.add_exception_handler(
        RequestValidationError,
        _validation_exception_handler,  # type: ignore[arg-type]
    )
    application.include_router(router)
    return application


app = create_app()
