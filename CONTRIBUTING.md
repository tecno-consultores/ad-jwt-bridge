# Guía de Contribución y Desarrollo

Gracias por contribuir a `ad-jwt-bridge`. Todo el ciclo de desarrollo y validación se ejecuta en contenedores Docker efímeros non-root (`Rule Zero`), sin necesidad de instalar Python, `uv`, `ruff` ni `mypy` en la máquina anfitriona.

## 1. Preparación Inicial del Entorno

1. Copia la plantilla de variables de entorno:
   ```bash
   cp env.example .env
   ```
2. Genera la clave RSA local (el script es ejecutable en el repositorio y aplica permisos `0600` atómicamente):
   ```bash
   ./setup_certs.sh
   ```
3. (Opcional) Instala los hooks locales de Git (`lefthook.yml`) para validar formato, tipos, secretos y Conventional Commits antes de cada commit:
   ```bash
   ./instalar-hooks.sh
   ```

## 2. Flujo de Desarrollo y Validación

* **Auditoría completa previa a commit (paridad 1:1 con CI):**
  ```bash
  make qa-ci
  ```
* **Auto-corrección de formato e imports (Ruff en Docker):**
  ```bash
  docker compose -f docker-compose.qa.yml run --rm -T -u "$(id -u):$(id -g)" qa-backend \
    bash -c "uv sync --frozen --all-extras -q && uv run --no-sync ruff format src/ tests/ && uv run --no-sync ruff check --fix src/ tests/"
  ```
* **Actualizar `uv.lock` tras modificar dependencias en `pyproject.toml`:**
  ```bash
  docker compose -f docker-compose.qa.yml run --rm -T -u "$(id -u):$(id -g)" qa-backend uv lock
  ```
* **Limpieza segura de cachés técnicas (sin `sudo` y sin borrar `certs/`, `.env` ni imágenes Docker):**
  ```bash
  make clean
  # o directamente:
  ./scripts/limpieza.sh
  ```

## 3. Convenciones de Código y Commits

* **Estructura del paquete:** `src/ad_jwt_bridge/` con capas unidireccionales `api -> ldap_service -> core` (verificadas en `.agents/boundaries.json`).
* **Calidad obligatoria:** `mypy --strict` en `src/` y `tests/`, complejidad ciclomática Grado A (`CC <= 5`), cobertura branch/line `>= 95%` y cero hallazgos `HIGH`/`CRITICAL` en Bandit y Trivy.
* **Mensajes de commit:** Usa **Conventional Commits** en español (ej. `feat(auth): añadir soporte multi-cliente en client_credentials`).
* **Documentación viva:** Actualiza `CHANGELOG.md` (`## [Unreleased]`), `TESTING.md` y `README.md` ante cualquier cambio de contrato o infraestructura.

## 4. Respuesta ante Filtración Accidental de Secretos o Claves

Si alguna vez se versionan accidentalmente `.env` o `certs/private_key.pem`, **ejecutar solo `git rm --cached` NO elimina el secreto del historial Git**:

1. **Rota inmediatamente** las claves/credenciales expuestas (`SERVICE_CLIENT_SECRET`, contraseñas AD y clave RSA con `./setup_certs.sh`).
2. Retira el archivo del índice (`git rm --cached .env certs/private_key.pem`) y verifica que `.gitignore` lo bloquea.
3. Si el commit ya fue publicado en un remoto, reescribe el historial con `git filter-repo` y notifica al equipo de seguridad según [`SECURITY.md`](SECURITY.md).
