# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Telemetría RED en formato Prometheus sin dependencias externas."""

from __future__ import annotations

import threading
from collections import defaultdict


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class MetricsRegistry:
    """Registro thread-safe de contadores HTTP, autenticación y latencia AD."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._http_requests: dict[tuple[str, str, str], int] = defaultdict(int)
        self._auth_attempts: dict[tuple[str, str], int] = defaultdict(int)
        self._ad_duration_sum: float = 0.0
        self._ad_duration_count: int = 0

    def observe_http(self, method: str, path: str, status_code: int) -> None:
        """Registra una solicitud HTTP completada."""
        with self._lock:
            self._http_requests[(method, path, str(status_code))] += 1

    def observe_auth(self, grant_type: str, outcome: str) -> None:
        """Registra resultado de autenticación (success, invalid, rate_limited, ad_error)."""
        with self._lock:
            self._auth_attempts[(grant_type, outcome)] += 1

    def observe_ad_duration(self, seconds: float) -> None:
        """Acumula latencia de autenticación contra Active Directory."""
        with self._lock:
            self._ad_duration_sum += max(0.0, seconds)
            self._ad_duration_count += 1

    def render_prometheus(self) -> str:
        """Renderiza métricas en formato Prometheus text/plain v0.0.4."""
        lines: list[str] = [
            "# HELP http_requests_total Total de peticiones HTTP atendidas por el broker.",
            "# TYPE http_requests_total counter",
        ]
        with self._lock:
            for (method, path, code), count in sorted(self._http_requests.items()):
                lines.append(
                    f'http_requests_total{{method="{_escape_label(method)}",'
                    f'path="{_escape_label(path)}",status="{_escape_label(code)}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP auth_attempts_total Total de intentos de emisión de tokens.",
                    "# TYPE auth_attempts_total counter",
                ]
            )
            for (grant, outcome), count in sorted(self._auth_attempts.items()):
                lines.append(
                    f'auth_attempts_total{{grant_type="{_escape_label(grant)}",'
                    f'outcome="{_escape_label(outcome)}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP ad_auth_duration_seconds Latencia acumulada de consultas AD.",
                    "# TYPE ad_auth_duration_seconds summary",
                    f"ad_auth_duration_seconds_sum {self._ad_duration_sum:.6f}",
                    f"ad_auth_duration_seconds_count {self._ad_duration_count}",
                ]
            )
        return "\n".join(lines) + "\n"
