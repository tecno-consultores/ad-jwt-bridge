# 🔒 Política de Seguridad — `ad-jwt-bridge`

## Versiones Soportadas

| Versión | Soportada | Notas |
| :--- | :---: | :--- |
| `0.2.x` | ✅ Sí | Versión endurecida con QA-11X, `uv.lock`, fail-closed y rotación JWKS |
| `0.1.0` | ❌ No | Reemplazada (contenía secretos por defecto, CORS abierto y `CERT_NONE`) |

---

## Modelo de Seguridad y Controles Activos

### 1. Transporte hacia Active Directory (Windows Server 2012 R2)
* **Uso de `ldap://` (puerto 389):** Soportado únicamente cuando el enlace entre el contenedor y el controlador de dominio viaja sobre un **túnel cifrado autenticado** (WireGuard, Tailscale o IPSec) en red privada aislada. Nunca expongas `ldap://` sobre redes no confiables.
* **Uso de `ldaps://` (puerto 636):** Verifica estrictamente la cadena X.509 (`AD_TLS_VERIFY=true`) y admite montar el certificado raíz interno vía `AD_CA_CERT_PATH=/app/certs/ad-ca.crt`. El modo `AD_TLS_ALLOW_INSECURE_LEGACY=true` está desactivado por defecto y debe evitarse en producción.
* **Anti-inyección y resiliencia:** Escape RFC 4515 (`escape_filter_chars`), rechazo de credenciales vacías (previene *anonymous bind*), `connect_timeout` + `receive_timeout` y cierre en `finally`.

### 2. Gestión y Rotación de Claves RSA (Zero-Downtime)
* El `kid` de cada clave pública se calcula determinísticamente mediante thumbprint SHA-256 (RFC 7638), evitando colisiones de caché en `PyJWKClient`.
* **Procedimiento de rotación sin interrupción:**
  1. Exporta la clave pública actual antes de rotar: `./setup_certs.sh --export-public` y cópiala a `certs/previous_public_key.pem`.
  2. Mueve la clave privada anterior fuera de `certs/private_key.pem` y genera una nueva: `./setup_certs.sh`.
  3. Configura `PREVIOUS_PUBLIC_KEY_PATH=/app/certs/previous_public_key.pem` y reinicia el contenedor (`docker compose up -d`). `/.well-known/jwks.json` publicará ambas claves.
  4. Tras superar el TTL máximo de tokens emitidos (`max(USER_TOKEN_EXPIRE_MINUTES, SERVICE_TOKEN_EXPIRE_MINUTES)`), elimina `PREVIOUS_PUBLIC_KEY_PATH` y borra la clave anterior de forma segura.

### 3. Superficie HTTP y Contenedores
* **Fail-closed:** `grant_type=client_credentials` no tiene credenciales por defecto y valida secretos mediante `secrets.compare_digest`.
* **Protección anti-fuerza bruta:** Rate limiting deslizante por IP y por usuario (`429` + `Retry-After`) para prevenir *password spraying* y bloqueos de cuentas en Active Directory.
* **Producción:** Con `APP_ENV=production` se deshabilitan `/docs`, `/redoc` y `/openapi.json`, se sanitizan respuestas `422`, se aplica HSTS + CSP estricta + `X-Content-Type-Options: nosniff` + `X-Frame-Options: DENY` + `Cache-Control: no-store` en `/token` y Uvicorn se ejecuta con `--no-server-header`.
* **Contenedor endurecido:** `Dockerfile` multi-stage con `uv sync --frozen --no-dev`, usuario non-root (`UID 10001`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, montaje `:ro` de `./certs` y escaneo Trivy (`HIGH/CRITICAL = 0`).

---

## Reporte de Vulnerabilidades

Si detectas una vulnerabilidad de seguridad, repórtala de forma privada a **Tecno Consultores** (`soporte@tecnoconsultores.net` / `sinfallas@gmail.com`) antes de abrir un issue público.
