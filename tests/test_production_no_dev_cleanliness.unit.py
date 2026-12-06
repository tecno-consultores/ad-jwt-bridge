# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Prueba unitaria AST y smoke de producción (--no-dev, Swagger cerrado, 422 sanitizado)."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.exceptions import RequestValidationError
from starlette.requests import Request

from ad_jwt_bridge.api.routes import create_app

FORBIDDEN_DEV_MODULES = {
    "pytest",
    "pytest_asyncio",
    "pytest_cov",
    "pytest_mock",
    "hypothesis",
    "freezegun",
    "radon",
    "mutmut",
    "schemathesis",
    "locust",
    "bandit",
    "pip_audit",
    "cyclonedx",
    "ruff",
    "mypy",
    "tox",
    "tox_uv",
    "py_spy",
    "pact",
    "unittest.mock",
}


def _resolve_src_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "src"


def _extract_imported_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.module:
        names = [node.module]
        names.extend(f"{node.module}.{alias.name}" for alias in node.names if alias.name != "*")
        return names
    return []


def _find_dev_import_violations(file_path: Path) -> list[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    violations: list[str] = []
    for node in ast.walk(tree):
        for full_name in _extract_imported_names(node):
            root_name = full_name.split(".")[0]
            if root_name in FORBIDDEN_DEV_MODULES or full_name in FORBIDDEN_DEV_MODULES:
                lineno = getattr(node, "lineno", 1)
                violations.append(f"{file_path.name}:{lineno} importa modulo dev '{full_name}'")
    return violations


def test_no_dev_dependencies_imported_in_production_source() -> None:
    """Verifica vía AST que src/ no importe dependencias exclusivas de dev."""
    src_dir = _resolve_src_dir()
    assert src_dir.is_dir(), f"Directorio src no encontrado en {src_dir}"
    python_files = list(src_dir.rglob("*.py"))
    assert python_files, "No se encontraron archivos Python en src/"

    violations: list[str] = []
    for file_path in python_files:
        violations.extend(_find_dev_import_violations(file_path))
    assert not violations, "Importaciones dev en src/:\n" + "\n".join(violations)


def test_production_app_instantiation_without_docs_and_swagger(
    session_rsa_keys: dict[str, Any],
) -> None:
    """Valida que create_app con APP_ENV=production desactive Swagger, Redoc y OpenAPI."""
    env_override = {
        "APP_ENV": "production",
        "PRIVATE_KEY_PATH": str(session_rsa_keys["primary_private_path"]),
    }
    with patch.dict(os.environ, env_override, clear=False):
        app = create_app()
        assert app.docs_url is None
        assert app.redoc_url is None
        assert app.openapi_url is None


@pytest.mark.asyncio
async def test_validation_exception_handler_sanitization(
    session_rsa_keys: dict[str, Any],
) -> None:
    """Valida que errores 422 de Pydantic se saniticen en APP_ENV=production."""
    scope = {"type": "http", "method": "POST", "path": "/token", "headers": []}
    fake_request = Request(scope)
    mock_exc = MagicMock(spec=RequestValidationError)
    mock_exc.errors.return_value = [
        {"loc": ["body", "password"], "msg": "field required", "type": "missing"}
    ]

    env_override = {
        "APP_ENV": "production",
        "PRIVATE_KEY_PATH": str(session_rsa_keys["primary_private_path"]),
    }
    with patch.dict(os.environ, env_override, clear=False):
        app_prod = create_app()
        fake_request.scope["app"] = app_prod
        handler: Any = app_prod.exception_handlers[RequestValidationError]
        resp_prod = await handler(fake_request, mock_exc)
        assert resp_prod.status_code == 422
        assert json.loads(resp_prod.body) == {
            "detail": "Los datos proporcionados no cumplen con los requisitos de validación."
        }
