# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Logging estructurado en JSON y sanitización contra Log Injection (CWE-117)."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MAX_LOG_VALUE_LEN = 256


def sanitize_log_value(value: object) -> str:
    """Elimina caracteres de control y saltos de línea para prevenir inyección de logs."""
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(value)).strip()
    if len(cleaned) > _MAX_LOG_VALUE_LEN:
        return f"{cleaned[:_MAX_LOG_VALUE_LEN]}..."
    return cleaned


class JsonLogFormatter(logging.Formatter):
    """Formateador JSON en UTC con milisegundos y saneamiento de campos."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=UTC).isoformat(timespec="milliseconds")
        payload: dict[str, Any] = {
            "timestamp": ts,
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_log_value(record.getMessage()),
        }
        extra_fields = getattr(record, "structured", None)
        if isinstance(extra_fields, dict):
            payload.update({str(k): sanitize_log_value(v) for k, v in extra_fields.items()})
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> None:
    """Configura el logger del paquete en formato JSON hacia stdout."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    pkg_logger = logging.getLogger("ad_jwt_bridge")
    pkg_logger.setLevel(numeric_level)
    if not pkg_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonLogFormatter())
        pkg_logger.addHandler(handler)
    pkg_logger.propagate = False
