# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
.PHONY: qa-lint qa-bash qa-unit qa-integration qa-contracts qa-bdd qa-docker-smoke qa-infra qa-ci qa-all certify clean-cache down-caches clean qa-clean

COMPOSE_FILE ?= docker-compose.qa.yml
SERVICE_NAME ?= qa-backend
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
QA_OFFLINE ?= 0
UV_SYNC_CMD = uv sync --frozen --all-extras -q $$([ "$${QA_OFFLINE:-0}" = "1" ] && printf -- "--offline")
export QA_UID QA_GID QA_OFFLINE

qa-lint:
	@echo "🔍 [11X] Ejecutando Secretos, Ruff, Mypy Strict (src+tests), Radon Grado A, Bandit SAST y ShellCheck..."
	@[ ! -x ./scripts/verificar-secretos.sh ] || ./scripts/verificar-secretos.sh
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" $(SERVICE_NAME) bash -c "\
		$(UV_SYNC_CMD) && \
		uv run --no-sync ruff check src/ tests/ && \
		uv run --no-sync ruff format --check src/ tests/ && \
		uv run --no-sync mypy --strict --cache-dir=/tmp/mypy-cache src/ tests/ && \
		test -z \"\$$(uv run --no-sync radon cc --min B src/)\" && \
		test -z \"\$$(uv run --no-sync radon mi --min B src/)\" && \
		uv run --no-sync bandit -c pyproject.toml -q -r src/ && \
		( [ \"\$${QA_OFFLINE:-0}\" = \"1\" ] || uv run --no-sync pip-audit )"
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -c "\
		shellcheck -x setup_certs.sh scripts/*.sh && \
		shfmt -i 2 -ci -d setup_certs.sh scripts/limpieza.sh"

qa-bash:
	@echo "🐚 [11X] Ejecutando ShellCheck, shfmt y BATS para scripts de operación..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -c "\
		shellcheck -x setup_certs.sh scripts/*.sh && \
		shfmt -i 2 -ci -d setup_certs.sh && \
		bats tests/bats/"

qa-unit:
	@echo "🧪 [11X] Ejecutando Pruebas Unitarias + BATS (Cobertura >= 95% branch/line)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src $(SERVICE_NAME) bash -c "\
		$(UV_SYNC_CMD) && \
		uv run --no-sync pytest -q --tb=short -m 'not integration and not real_ad and not docker_e2e' \
			--cov=ad_jwt_bridge --cov-branch --cov-fail-under=95 --cov-report=xml:coverage.xml --cov-report=term-missing:skip-covered"
	@$(MAKE) qa-bash

qa-integration:
	@echo "🔗 [11X] Ejecutando Integración Real contra Servidor LDAP/LDAPS Efímero (Docker)..."
	@bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f \"$(COMPOSE_FILE)\" down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" up -d --wait --wait-timeout 60 ldap-test && \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" \
			-e QA_OFFLINE="$(QA_OFFLINE)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src \
			-e QA_LDAP_HOST=ldap-test -e QA_LDAP_PORT=3389 -e QA_LDAPS_PORT=3636 -e QA_LDAP_CA_CERT=/tmp/ldap-certs/ca.crt \
			$(SERVICE_NAME) bash -c "\
			$(UV_SYNC_CMD) && \
			uv run --no-sync pytest -q --tb=short --no-cov -m \"integration and not real_ad\""'

qa-contracts:
	@echo "🤝 [11X] Ejecutando Contratos de Consumidor JWKS/OAuth2..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e QA_OFFLINE="$(QA_OFFLINE)" -e PYTHONPATH=/app/src $(SERVICE_NAME) bash -c "\
		$(UV_SYNC_CMD) && \
		uv run --no-sync pytest -q --tb=short --no-cov tests/contracts/"

qa-bdd:
	@echo "📚 [11X] Ejecutando Pruebas BDD de Caja Negra (Karate Labs API)..."
	@bash -c 'trap "docker compose --project-directory \"$(PROJECT_DIR)\" -f \"$(COMPOSE_FILE)\" down --remove-orphans >/dev/null 2>&1 || true" EXIT; \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" up -d --wait --wait-timeout 60 ldap-test api && \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T karatelabs mvn -B -q clean test'

qa-docker-smoke:
	@echo "🐳 [11X] Ejecutando Smoke Test E2E Real de Dockerfile y docker-compose.yml..."
	@./scripts/smoke-docker-compose.sh

qa-infra:
	@echo "🛡️ [11X] Auditando IaC, workflows y lockfiles con Trivy..."
	@./scripts/auditar-infra.sh

qa-ci: qa-lint qa-unit qa-contracts qa-integration qa-bdd qa-docker-smoke qa-infra
	@echo "✅ [11X] Paridad Pre-Push 1:1 con CI certificada."

qa-all: qa-ci

certify:
	@[ -x ./.agents/scripts/certify_task_completion.sh ] && ./.agents/scripts/certify_task_completion.sh || echo "⚠️ [SKIPPED] certify_task_completion.sh no instalado."

clean-cache:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" --profile "*" down --remove-orphans >/dev/null 2>&1 || \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true

down-caches:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" --profile "*" down -v --remove-orphans >/dev/null 2>&1 || \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down -v --remove-orphans >/dev/null 2>&1 || true

clean: clean-cache
	@./scripts/limpieza.sh

qa-clean: clean
