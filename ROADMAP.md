# 🗺️ Hoja de Ruta — `ad-jwt-bridge`

| Hito | Alcance | Prioridad | Estado | Progreso |
| :--- | :--- | :---: | :---: | :---: |
| **Hito 1** | Remediación integral de seguridad, Docker, pruebas de mundo real y QA-11X (`standard`) | Crítica | ✅ Completado | `100%` |
| **Hito 2** | Evolución futura: grupos anidados opcionales, revocación y rate-limit distribuido (KeyDB) | Media | ⏳ Pendiente | `0%` |

## Hito 1: Remediación integral de seguridad, Docker, pruebas de mundo real y QA-11X (`standard`)
- [x] Configurar tier `standard` en `.qa-11x.json`, conector `AGENTS.md`, `Makefile`, `lefthook.yml` y CI `.github/workflows/qa-11x-pr.yml`.
- [x] Eliminar vulnerabilidades críticas (secretos hardcodeados, CORS `*`, inyección LDAP, `CERT_NONE`, bloqueo async, `receive_timeout` ausente).
- [x] Implementar `Dockerfile` multi-stage non-root, `uv.lock`, `docker-compose.yml` endurecido, `setup_certs.sh` atómico y `scripts/limpieza.sh` MIT.
- [x] Construir pruebas de mundo real (JWT↔JWKS, `PyJWKClient`, socket *tarpit*, LDAP/LDAPS efímero, Karate BDD, BATS y smoke E2E de Compose) con cobertura `>= 95%`.
- [x] Certificar compuerta QA-11X (`certify_task_completion.sh`), Trivy (`0` HIGH/CRITICAL) y documentación sincronizada.

## Hito 2: Evolución futura
- [ ] Evaluar resolución opcional de grupos anidados AD (`LDAP_MATCHING_RULE_IN_CHAIN`) bajo flag configurable.
- [ ] Evaluar backend opcional KeyDB para rate limiting distribuido en despliegues multi-réplica.
