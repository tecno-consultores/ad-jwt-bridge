# AD JWT Bridge

Microservicio construido con FastAPI que actúa como **Identity Broker** entre aplicaciones/microservicios y un controlador de dominio **Active Directory** (vía LDAP/LDAPS), emitiendo **JSON Web Tokens (JWT)** firmados asimétricamente con **RS256** y verificables sin conexión directa al AD mediante `GET /.well-known/jwks.json`.

## Características Principales

* **Configuración y DTOs estrictos con Pydantic:** Validación fail-closed al arranque mediante `pydantic-settings` y modelos `ConfigDict(extra="forbid")`.
* **Seguridad por diseño:**
  * Sin secretos hardcodeados (modo *fail-closed* en `client_credentials` con comparación en tiempo constante `secrets.compare_digest` y soporte multi-cliente vía `SERVICE_CLIENTS_JSON`).
  * Escape RFC 4515 contra inyección LDAP, parseo de `memberOf` con `ldap3.utils.dn.parse_dn` (soporta comas escapadas `\,`), `connect_timeout` + `receive_timeout` reales y `conn.unbind()` garantizado en `finally`.
  * Rotación de claves JWKS sin tiempo de inactividad: `kid` determinista por thumbprint SHA-256 (RFC 7638) y soporte opcional de clave pública anterior (`PREVIOUS_PUBLIC_KEY_PATH`).
  * Rate limiting en memoria (ventana deslizante por IP y usuario), CORS restringido por lista explícita (`ALLOWED_ORIGINS`), cabeceras OSHP, Swagger/OpenAPI deshabilitado fuera de `development` y sanitización de errores `422` en producción.
* **No bloqueante y observable:** Llamadas LDAP ejecutadas fuera del event loop (`asyncio.to_thread`), logging estructurado JSON sanitizado contra Log Injection y endpoints `/health`, `/ready` y `/metrics` (Prometheus).
* **Despliegue endurecido y QA 11X:** `Dockerfile` multi-stage non-root (`UID 10001`) con `uv.lock`, `docker-compose.yml` con `read_only: true` y `cap_drop: [ALL]`, CI automatizado en GitHub Actions y pruebas de mundo real (unitarias `>= 95%` branch, criptografía JWT↔JWKS, socket TCP *tarpit*, LDAP/LDAPS efímero, Karate BDD, BATS, Trivy y smoke test E2E de Compose).

---

## Configuración

Copia la plantilla oficial [`env.example`](env.example) a `.env` y ajusta los valores de tu entorno:

```bash
cp env.example .env
```

> **Seguridad de transporte con Windows Server 2012 R2:** Si utilizas `ldap://` (puerto 389) hacia un controlador legado sin LDAPS, el tráfico **debe** circular exclusivamente a través de un túnel cifrado (WireGuard, Tailscale o IPSec). Cuando utilices `ldaps://` (puerto 636), el cliente verifica el certificado TLS por defecto (`AD_TLS_VERIFY=true`) admitiendo una CA privada mediante `AD_CA_CERT_PATH` (existe un flag opt-in `AD_TLS_ALLOW_INSECURE_LEGACY=true` solo para transición temporal).
>
> **Formato de `AD_DOMAIN`:** El broker autentica usando UPN (`usuario@dominio.local`). Configura `AD_DOMAIN` con el **sufijo DNS/UPN** (ej. `dominio.local`), **no** con el nombre corto NetBIOS.

### Variables de Entorno Principales

| Variable | Obligatoria | Descripción |
| :--- | :---: | :--- |
| `APP_ENV` | No | `development` (habilita `/docs`), `qa_test` o `production` (default en `Dockerfile`). |
| `AD_URL`, `AD_DOMAIN`, `AD_SEARCH_BASE`, `AD_TIMEOUT` | Sí (para `password`) | Parámetros LDAP/LDAPS y timeout real de conexión/lectura (`1..60s`). |
| `AD_TLS_VERIFY`, `AD_CA_CERT_PATH`, `AD_TLS_ALLOW_INSECURE_LEGACY` | No | Política TLS cuando `AD_URL` usa `ldaps://`. |
| `PRIVATE_KEY_PATH`, `PREVIOUS_PUBLIC_KEY_PATH` | Sí / No | Ruta de clave privada RSA activa y clave pública anterior para rotación JWKS. |
| `JWT_ISSUER`, `JWT_AUDIENCE`, `USER_TOKEN_EXPIRE_MINUTES`, `SERVICE_TOKEN_EXPIRE_MINUTES` | No | Emisor, audiencia y TTLs de los tokens emitidos. |
| `SERVICE_CLIENT_ID` + `SERVICE_CLIENT_SECRET` o `SERVICE_CLIENTS_JSON` | Sí (para M2M) | Credenciales de uno o múltiples microservicios clientes (fail-closed si faltan). |
| `ALLOWED_ORIGINS` | No | Lista CSV de orígenes CORS permitidos (rechaza `*`). |
| `RATE_LIMIT_MAX_ATTEMPTS`, `RATE_LIMIT_WINDOW_SECONDS` | No | Cuota deslizante por IP y por usuario en `POST /token`. |

---

## Preparación y Ejecución

### 1. Generar la Clave Privada RSA (Obligatorio)

`setup_certs.sh` crea la clave RSA de forma atómica con `umask 077` (`0600`) y valida su integridad con `openssl rsa -check`:

```bash
./setup_certs.sh
```

Para preparar una rotación de claves sin tiempo de inactividad, consulta [`SECURITY.md`](SECURITY.md).

### 2. Levantar el Servicio con Docker Compose

```bash
docker compose up -d --build
```

El servicio queda expuesto en `http://127.0.0.1:8000` (configurable con `APP_BIND_HOST` y `APP_PORT`). Verifica su estado:

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/ready
curl -fsS http://127.0.0.1:8000/.well-known/jwks.json
```

> En `APP_ENV=development` también está disponible Swagger UI en `http://127.0.0.1:8000/docs`. En `production` las rutas `/docs`, `/redoc` y `/openapi.json` responden `404`.

### 3. Ejecutar la Suite de Validación

Todas las pruebas se ejecutan aisladas en contenedores efímeros (`docker-compose.qa.yml`). Consulta la guía completa en [`TESTING.md`](TESTING.md):

```bash
make qa-ci        # Lint + Unit (>=95%) + BATS + Contracts + LDAP real + Karate BDD + Docker Smoke + Trivy
make clean        # Limpieza segura sin root vía ./scripts/limpieza.sh
```

---

## Endpoints

| Método y Ruta | Acceso | Descripción |
| :--- | :---: | :--- |
| `GET /.well-known/jwks.json` | Público | Conjunto de claves públicas RSA (`RS256`) con `kid` RFC 7638 (`Cache-Control: public, max-age=300`). |
| `POST /token` | Auth | Emite JWTs para `grant_type=password` (Active Directory, incluye `display_name` y `roles`) y `grant_type=client_credentials` (M2M). Errores RFC 6749 §5.2 (`400`, `401`, `429`, `503`) y `Cache-Control: no-store`. |
| `GET /health` | Operativo | Liveness check (`{"status": "healthy", "service": "ad-jwt-bridge", "version": "..."}`). |
| `GET /ready` | Operativo | Readiness check confirmando keyring RSA cargado y `active_kid` (`503` si degradado). |
| `GET /metrics` | Operativo | Métricas RED en formato Prometheus (`http_requests_total`, `auth_attempts_total`, `ad_auth_duration_seconds`). |

---

## Ejemplo de Consumidor en Otro Microservicio FastAPI

Este patrón está verificado automáticamente por [`tests/contracts/test_jwks_consumer_contract.py`](tests/contracts/test_jwks_consumer_contract.py):

```python
# Dependencias en el microservicio consumidor:
# uv pip install fastapi "PyJWT[crypto]"

from typing import Any

import jwt
from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

app = FastAPI()
security = HTTPBearer()

# En producción usa siempre HTTPS (detrás de Nginx/Traefik/Caddy) o red interna cifrada
JWKS_URL = "https://auth.ejemplo.interno/.well-known/jwks.json"
EXPECTED_AUDIENCE = "ad-jwt-bridge-clients"
jwks_client = jwt.PyJWKClient(JWKS_URL, timeout=5)


def verificar_token(
    credentials: HTTPAuthorizationCredentials = Security(security),
) -> dict[str, Any]:
    raw_jwt = credentials.credentials
    try:
        signing_key = jwks_client.get_signing_key_from_jwt(raw_jwt)
        return jwt.decode(
            raw_jwt,
            signing_key.key,
            algorithms=["RS256"],
            issuer="ad-jwt-bridge",
            audience=EXPECTED_AUDIENCE,
            options={"require": ["exp", "iat", "nbf", "jti", "iss", "sub", "aud"]},
        )
    except jwt.PyJWKClientConnectionError as exc:
        raise HTTPException(
            status_code=503, detail="Identity Broker temporalmente no disponible"
        ) from exc
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=401, detail="El token ha expirado") from exc
    except (jwt.PyJWKClientError, jwt.InvalidTokenError) as exc:
        raise HTTPException(
            status_code=401, detail="Token inválido o firma desconocida"
        ) from exc


@app.get("/recurso-protegido")
def ruta_privada(user_data: dict[str, Any] = Depends(verificar_token)) -> dict[str, Any]:
    return {
        "usuario": user_data["sub"],
        "nombre": user_data.get("display_name"),
        "tipo": user_data.get("type"),
        "roles": user_data.get("roles", []),
    }
```

---

## Documentación Relacionada

* [`TESTING.md`](TESTING.md) — Estrategia de pruebas de mundo real y comandos QA 11X.
* [`SECURITY.md`](SECURITY.md) — Política de seguridad, modelo de amenazas y guía de rotación de claves RSA.
* [`CONTRIBUTING.md`](CONTRIBUTING.md) — Flujo de contribución, hooks y recuperación ante incidentes.
* [`CHANGELOG.md`](CHANGELOG.md) — Historial de cambios.
* [`AUTHORS.md`](AUTHORS.md) y [`LICENSE`](LICENSE) — Autoría y licencia MIT.

Copyright (C) 2026 Jesús Palencia `<sinfallas@gmail.com>` (Creado en Tecno Consultores)
