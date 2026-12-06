# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Cliente LDAP/LDAPS endurecido para Active Directory con escape RFC 4515 y timeouts reales."""

from __future__ import annotations

import logging
import re
import ssl
from dataclasses import dataclass
from typing import Any

from ldap3 import NONE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import (
    LDAPException,
    LDAPSocketOpenError,
    LDAPSocketReceiveError,
)
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import parse_dn

from ad_jwt_bridge.core.logging_utils import sanitize_log_value

logger = logging.getLogger("ad_jwt_bridge.ldap")
_RFC4514_UNESCAPE_RE = re.compile(r"\\([,=+<>#;\"\\ ])")


class ADConnectionError(RuntimeError):
    """Error de red, TLS o timeout al comunicarse con el controlador Active Directory."""


@dataclass(frozen=True)
class ADClientConfig:
    """Parámetros inmutables de conexión al controlador Active Directory."""

    server_uri: str
    domain: str
    search_base: str
    timeout: int = 5
    tls_verify: bool = True
    ca_cert_path: str | None = None
    tls_allow_insecure_legacy: bool = False


@dataclass(frozen=True)
class ADUserInfo:
    """Identidad y grupos extraídos del directorio tras autenticación exitosa."""

    username: str
    display_name: str
    groups: tuple[str, ...]


def normalize_username(raw_username: str, domain: str) -> tuple[str, str]:
    """Normaliza formatos 'user', 'user@dominio' o 'DOMINIO\\user' a (sam_account, upn)."""
    cleaned = raw_username.strip()
    if "@" in cleaned:
        sam = cleaned.split("@", 1)[0].strip()
        return sam, cleaned
    if "\\" in cleaned:
        sam = cleaned.split("\\", 1)[1].strip()
        return sam, f"{sam}@{domain}"
    return cleaned, f"{cleaned}@{domain}"


def extract_cn_from_dn(dn_str: str) -> str | None:
    """Extrae el valor del primer RDN (CN) respetando comas escapadas RFC 4514."""
    text = dn_str.strip()
    if not text:
        return None
    try:
        parsed = parse_dn(text, escape=True)
    except Exception:
        return None
    if not parsed:
        return None
    _, attr_value, _ = parsed[0]
    unescaped = _RFC4514_UNESCAPE_RE.sub(r"\1", str(attr_value))
    cleaned = unescaped.strip()
    return cleaned or None


def _build_tls_config(config: ADClientConfig) -> Tls | None:
    if not config.server_uri.lower().startswith("ldaps://"):
        return None
    if config.tls_allow_insecure_legacy:
        logger.warning(
            "LDAPS en modo legacy sin verificación de certificado "
            "(AD_TLS_ALLOW_INSECURE_LEGACY=true)."
        )
        return Tls(validate=ssl.CERT_NONE, ciphers="ALL:@SECLEVEL=0")
    validate_mode = ssl.CERT_REQUIRED if config.tls_verify else ssl.CERT_NONE
    return Tls(
        validate=validate_mode,
        ca_certs_file=config.ca_cert_path,
        version=ssl.PROTOCOL_TLS_CLIENT,
    )


def _read_attr_from_dict(entry: Any, attr_name: str) -> list[str] | None:
    attrs_dict = getattr(entry, "entry_attributes_as_dict", None)
    if not isinstance(attrs_dict, dict) or attr_name not in attrs_dict:
        return None
    raw = attrs_dict[attr_name]
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw]
    return [str(raw)]


def _read_attr_object(attr: Any) -> list[str]:
    values = getattr(attr, "values", None)
    if isinstance(values, (list, tuple)):
        return [str(item) for item in values]
    text = str(attr).strip()
    return [text] if text else []


def _read_attr_values(entry: Any, attr_name: str) -> list[str]:
    from_dict = _read_attr_from_dict(entry, attr_name)
    if from_dict is not None:
        return from_dict
    attr = getattr(entry, attr_name, None)
    if attr is None:
        return []
    return _read_attr_object(attr)


def _extract_display_name(entry: Any, fallback: str) -> str:
    values = _read_attr_values(entry, "displayName")
    if values and values[0].strip():
        return values[0].strip()
    return fallback


def _extract_user_info(entries: list[Any], sam_account: str) -> ADUserInfo:
    if not entries:
        return ADUserInfo(username=sam_account, display_name=sam_account, groups=())
    entry = entries[0]
    display_name = _extract_display_name(entry, sam_account)
    raw_groups = _read_attr_values(entry, "memberOf")
    parsed_groups = tuple(
        cn for raw_dn in raw_groups if (cn := extract_cn_from_dn(raw_dn)) is not None
    )
    return ADUserInfo(username=sam_account, display_name=display_name, groups=parsed_groups)


def _resolve_valid_principal(username: str, password: str, domain: str) -> tuple[str, str] | None:
    if not username.strip() or not password:
        return None
    sam_account, user_principal = normalize_username(username, domain)
    if not sam_account:
        return None
    return sam_account, user_principal


class ADClient:
    """Cliente LDAP/LDAPS para autenticar usuarios contra Active Directory y extraer grupos."""

    def __init__(self, config: ADClientConfig) -> None:
        self.config = config
        self.use_ssl = config.server_uri.lower().startswith("ldaps://")
        self.tls_config = _build_tls_config(config)

    def _open_and_query(self, sam_account: str, user_principal: str, password: str) -> ADUserInfo:
        server = Server(
            self.config.server_uri,
            get_info=NONE,
            connect_timeout=self.config.timeout,
            tls=self.tls_config if self.use_ssl else None,
        )
        conn: Connection | None = None
        try:
            conn = Connection(
                server,
                user=user_principal,
                password=password,
                auto_bind=True,
                receive_timeout=self.config.timeout,
            )
            safe_sam = escape_filter_chars(sam_account)
            search_filter = f"(&(objectclass=person)(sAMAccountName={safe_sam}))"
            conn.search(
                search_base=self.config.search_base,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=["memberOf", "displayName"],
            )
            return _extract_user_info(list(conn.entries), sam_account)
        finally:
            if conn is not None:
                conn.unbind()

    def authenticate_and_get_groups(self, username: str, password: str) -> ADUserInfo | None:
        """Autentica contra AD; retorna ADUserInfo, None en credenciales inválidas o error red."""
        resolved = _resolve_valid_principal(username, password, self.config.domain)
        if resolved is None:
            return None
        sam_account, user_principal = resolved
        try:
            return self._open_and_query(sam_account, user_principal, password)
        except (
            LDAPSocketOpenError,
            LDAPSocketReceiveError,
            TimeoutError,
            ssl.SSLError,
            OSError,
        ) as exc:
            logger.error(
                "Error de red/TLS o timeout conectando al AD: %s",
                sanitize_log_value(exc),
            )
            raise ADConnectionError("Controlador Active Directory inalcanzable o timeout.") from exc
        except LDAPException as exc:
            logger.warning(
                "Fallo de autenticación en AD para usuario '%s': %s",
                sanitize_log_value(sam_account),
                sanitize_log_value(exc),
            )
            return None
