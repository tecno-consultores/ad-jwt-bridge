# Estrategia de Pruebas (Testing — Estándar QA 11X)

En `ad-jwt-bridge` cada componente funcional (criptografía JWT↔JWKS, timeouts de red, concurrencia async, protocolo LDAP/LDAPS, scripts Bash, `Dockerfile` y `docker-compose.yml`) cuenta con pruebas verificables en condiciones reales dentro de contenedores Docker efímeros non-root (`Rule Zero`).

---

## 1. Capas de Validación Implementadas

### A. Calidad Estática, Seguridad SAST y Complejidad (`make qa-lint`)
* **Secretos:** `./scripts/verificar-secretos.sh` (bloquea claves privadas, `.env` o secretos hardcodeados).
* **Estilo y formato:** `ruff check src/ tests/` y `ruff format --check src/ tests/` (reglas `E, F, I, W, B, S, C90, UP, SIM, PLR`, `target-version = "py311"`).
* **Tipado estricto:** `mypy --strict src/ tests/` auditando el **100% de `src/` y `tests/`**.
* **Complejidad y mantenibilidad:** `radon cc --min B src/` (`CC <= 5`, Grado A) y `radon mi --min B src/` (Grado A).
* **SAST y CVEs:** `bandit -c pyproject.toml -r src/` y `pip-audit`.
* **Scripts Shell:** `shellcheck -x setup_certs.sh scripts/*.sh` y `shfmt -i 2 -ci -d`.

### B. Pruebas Unitarias y de Comportamiento Real (`make qa-unit`)
* **Aislamiento criptográfico (`tests/conftest.py`):** Genera pares de claves RSA temporales en `tmp_path_factory` (nunca escribe ni contamina `./certs/private_key.pem`).
* **Cobertura obligatoria:** `>= 95%` de cobertura de sentencias y ramas (`--cov-branch --cov-fail-under=95`) sobre `src/ad_jwt_bridge/`.
* **Pruebas reales sin "mocks ciegos":**
  * Verificación criptográfica completa `POST /token` → `GET /.well-known/jwks.json` → `PyJWKSet` + rotación multi-clave + rechazo de tokens alterados o expirados (`tests/unit/test_security.py`, `tests/unit/test_api.py`).
  * **Socket TCP *tarpit* real** en `127.0.0.1` que acepta conexión y nunca responde, comprobando por cronómetro que `AD_TIMEOUT` (`connect_timeout` + `receive_timeout`) aborta con `ADConnectionError` (`tests/unit/test_ldap_client.py`).
  * **Concurrencia async real:** verifica que una autenticación LDAP bloqueante no congela `GET /.well-known/jwks.json` (`tests/unit/test_api.py`).
  * **Blindaje `--no-dev` y producción:** verifica vía AST cero imports dev en `src/`, desactivación de `/docs`/`/redoc`/`/openapi.json` y sanitización de errores `422` en `APP_ENV=production` (`tests/test_production_no_dev_cleanliness.unit.py`).
* **Scripts Bash (`tests/bats/`):** Suite BATS validando `setup_certs.sh` (`chmod 600`, `openssl rsa -check`, idempotencia SHA-256, recuperación ante 0 bytes, `--export-public`) y `scripts/limpieza.sh` (sin `root`, preserva `certs/` y `.env`, exige `--yes` en `--docker-prune`).

### C. Contratos de Consumidor JWKS (`make qa-contracts`)
* [`tests/contracts/test_jwks_consumer_contract.py`](tests/contracts/test_jwks_consumer_contract.py) ejecuta el patrón real de microservicio consumidor con `jwt.PyJWKClient` sobre HTTP local: valida tokens antes y después de rotar claves, rechaza tokens expirados/audiencia errónea/`kid` forjado con `401` (nunca `500`) y devuelve `503` si el broker está caído.

### D. Integración Real contra Servidor LDAP/LDAPS Efímero (`make qa-integration`)
* Levanta el contenedor efímero `ldap-test` (`tests/fixtures/ldap_test_server.py`, protocolo binario RFC 4511 sobre TCP `3389` y TLS `3636` con CA X.509 efímera) y ejecuta [`tests/integration/test_ldap_real_protocol.py`](tests/integration/test_ldap_real_protocol.py) **sin mocks de `ldap3`**:
  * Bind UPN real sobre `ldap://`, extracción de `displayName` y grupos con comas escapadas (`TI, Soporte`) verificados dentro del JWT firmado.
  * `ldaps://` con validación estricta de CA (pasa con CA confiable, **rechaza con `503` si falta la CA** evitando MitM, y soporta opt-in `AD_TLS_ALLOW_INSECURE_LEGACY=true`).
  * Timeout real de lectura LDAP (`AD_TIMEOUT=1` contra respuesta lenta de 4s → `503`).

### E. BDD de Caja Negra con Karate Labs (`make qa-bdd`)
* Levanta `ldap-test` + `api` en `docker-compose.qa.yml` y ejecuta [`test/api_test.feature`](test/api_test.feature) validando `/health`, `/ready`, `/metrics`, `/.well-known/jwks.json`, `POST /token` (`client_credentials`, `password`, errores `400`/`401`) y cabeceras OSHP.

### F. Smoke Test E2E Real de `Dockerfile` y `docker-compose.yml` (`make qa-docker-smoke`)
* [`scripts/smoke-docker-compose.sh`](scripts/smoke-docker-compose.sh) valida `docker compose config -q`, construye el `Dockerfile` con `uv.lock`, verifica ejecución non-root (`id -u != 0`), genera una clave efímera con `./setup_certs.sh`, levanta `docker-compose.yml`, valida HTTP real + `PyJWKClient`, reinicia el contenedor `api` y confirma que el JWT emitido antes del reinicio sigue siendo criptográficamente válido.

### G. Auditoría IaC y CVEs (`make qa-infra`)
* `./scripts/auditar-infra.sh` ejecuta guardas estáticas de CI/Compose y escaneo `trivy config` + `trivy fs` (`HIGH/CRITICAL = 0`).

### H. Prueba Manual contra Active Directory Real (`-m real_ad`)
* [`tests/integration/test_ad_connection.py`](tests/integration/test_ad_connection.py) valida el flujo completo `POST /token` → verificación JWKS contra el Windows Server 2012 R2 configurado en `.env`. Usa un usuario inexistente para el caso `401` evitando bloquear la cuenta real `TEST_AD_USER`, y se ejecuta con `--no-cov` para no chocar con el umbral global de cobertura unitaria.

---

## 2. Comandos de Ejecución

```bash
# Paridad completa 1:1 con CI (recomendado antes de commit)
make qa-ci

# Etapas individuales
make qa-lint
make qa-unit
make qa-bash
make qa-contracts
make qa-integration
make qa-bdd
make qa-docker-smoke
make qa-infra

# Matriz multi-versión Python (3.11, 3.12, 3.13 + lint + typecheck) vía tox
docker compose -f docker-compose.qa.yml run --rm -T -u "$(id -u):$(id -g)" qa-backend \
  bash -c "uv sync --frozen --all-extras -q && uv run --no-sync tox"

# Prueba manual contra Active Directory real (requiere .env con TEST_AD_USER y TEST_AD_PASSWORD)
docker compose -f docker-compose.qa.yml run --rm -T --env-file .env -u "$(id -u):$(id -g)" \
  -e PYTHONPATH=/app/src qa-backend \
  bash -c "uv sync --frozen --all-extras -q && uv run --no-sync pytest -v -s --no-cov -m real_ad"
```
