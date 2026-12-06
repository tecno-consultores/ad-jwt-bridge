# Changelog

Todos los cambios notables de **ad-jwt-bridge** se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y Versionado Semántico.

## [Unreleased]

### Cambios Incompatibles (Breaking Changes)
- **Paquete migrado a `src-layout` estándar:** El módulo raíz pasa de `src.*` a `ad_jwt_bridge.*` (entrypoint Uvicorn: `ad_jwt_bridge.api.routes:app`), eliminando colisiones en `site-packages`.
- **Requisito mínimo de Python:** Actualizado a `requires-python = ">=3.11"` alineado con `ruff target-version = "py311"` y la matriz `tox` (`py311`, `py312`, `py313`).
- **Fail-closed en `client_credentials`:** Eliminadas las credenciales hardcodeadas por defecto (`microservicio-cliente` / `secreto-robusto-123`). Si no se configura `SERVICE_CLIENTS_JSON` ni `SERVICE_CLIENT_ID`/`SERVICE_CLIENT_SECRET`, el endpoint rechaza toda solicitud con `401 invalid_client`.
- **Contrato de errores OAuth2 RFC 6749 §5.2 y HTTP `503`:** `POST /token` devuelve `{"error", "error_description", "detail"}` con `Cache-Control: no-store`, distinguiendo `503 temporarily_unavailable` cuando Active Directory no responde de `401 invalid_grant`.
- **CORS restringido:** `ALLOWED_ORIGINS` es explícito y rechaza `*` cuando hay credenciales habilitadas.
- **Script `limpieza.sh` reemplazado:** Se retiró el script raíz con licencia GPL-2 y `docker system prune -af` como `root`, sustituido por `./scripts/limpieza.sh` (MIT, sin `sudo`, seguro).

### Añadido
- **Configuración tipada Pydantic (`ad_jwt_bridge.core.config`):** Validación estricta de `AD_URL`, `AD_TIMEOUT`, `ALLOWED_ORIGINS`, TTLs configurables y soporte multi-cliente (`SERVICE_CLIENTS_JSON`).
- **Rotación de claves JWKS sin downtime:** `kid` determinista RFC 7638 (SHA-256), `PREVIOUS_PUBLIC_KEY_PATH` opcional, claims estándar (`iat`, `nbf`, `jti`, `iss`, `aud`), `display_name` en JWT de usuario y `expires_in` en `/token`.
- **Protección contra fuerza bruta y observabilidad:** Rate limiting en memoria por IP y usuario (`429` + `Retry-After`), cabeceras OSHP, logging JSON sanitizado contra Log Injection, y endpoints `/health`, `/ready` y `/metrics` (Prometheus).
- **Infraestructura de producción endurecida:** `Dockerfile` multi-stage non-root (`UID 10001`) con `uv.lock`, `.dockerignore`, `docker-compose.yml` con `read_only: true`, `cap_drop: [ALL]`, `healthcheck` y `--no-server-header`.
- **Suite de pruebas de mundo real:** Criptografía JWT↔JWKS + contrato `PyJWKClient`, socket TCP *tarpit* real para `AD_TIMEOUT`, concurrencia async sin bloqueo, servidor efímero RFC 4511 LDAP/LDAPS en `docker-compose.qa.yml`, Karate Labs BDD (`test/api_test.feature`), BATS (`tests/bats/`), smoke test real de `docker-compose.yml` (`scripts/smoke-docker-compose.sh`) y CI en `.github/workflows/qa-11x-pr.yml`.
- **Gobernanza QA-11X (`standard`):** `.qa-11x.json`, `AGENTS.md`, `Makefile`, `lefthook.yml`, `SECURITY.md`, `ROADMAP.md`, `.agents/boundaries.json` y grafo AST Graphify.

### Corregido
- Bloqueo del event loop de FastAPI por llamadas LDAP síncronas (migrado a `asyncio.to_thread`).
- Inyección LDAP en filtro `sAMAccountName` (escapado con `escape_filter_chars`), falta de `receive_timeout`, fuga de conexiones sin `conn.unbind()` en `finally`, `get_info=ALL` reemplazado por `NONE`, parseo frágil de `memberOf` reemplazado por `ldap3.utils.dn.parse_dn`, y normalización de usuarios UPN/NetBIOS.
- Efecto secundario al importar `security.py` y contaminación de `./certs/` desde `tests/conftest.py` (ahora aislado en `tmp_path_factory`).
- Validación de `int_to_base64url(0)` y rechazo de claves PEM vacías, corruptas o no-RSA.
- Permisos `+x`, `umask 077`, escritura atómica y validación `openssl rsa -check` en `setup_certs.sh`.
- `tox.ini` incluyendo `lint` y `typecheck` en `env_list` y auditando `src/` y `tests/`.
- `tests/integration/test_ad_connection.py` tipado estrictamente, respetando `AD_TIMEOUT`, sin riesgo de bloquear `TEST_AD_USER` y compatible con `--no-cov`.

## [0.1.0] - 2026-09-24

### Añadido
- Línea base inicial de `ad-jwt-bridge`.
