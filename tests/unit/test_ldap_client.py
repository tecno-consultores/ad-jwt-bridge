# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Pruebas unitarias y de socket TCP real (tarpit) para ADClient."""

from __future__ import annotations

import logging
import socket
import ssl
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from ldap3 import NONE
from ldap3.core.exceptions import LDAPException, LDAPSocketOpenError

from ad_jwt_bridge.ldap_service.client import (
    ADClient,
    ADClientConfig,
    ADConnectionError,
    extract_cn_from_dn,
    normalize_username,
)


def test_normalize_username_handles_sam_upn_and_netbios() -> None:
    assert normalize_username("jdoe", "corp.local") == ("jdoe", "jdoe@corp.local")
    assert normalize_username("jdoe@corp.local", "other.local") == ("jdoe", "jdoe@corp.local")
    assert normalize_username("CORP\\jdoe", "corp.local") == ("jdoe", "jdoe@corp.local")
    assert normalize_username("  jdoe  ", "corp.local") == ("jdoe", "jdoe@corp.local")


def test_extract_cn_from_dn_handles_escaped_commas_and_malformed_dns() -> None:
    assert extract_cn_from_dn("CN=Admins,OU=Groups,DC=corp,DC=local") == "Admins"
    assert extract_cn_from_dn(r"CN=TI\, Soporte,OU=Groups,DC=corp,DC=local") == "TI, Soporte"
    assert extract_cn_from_dn("CN=A=B,OU=Groups,DC=corp,DC=local") == "A=B"
    assert extract_cn_from_dn("") is None
    assert extract_cn_from_dn("MALFORMED_WITHOUT_EQUALS") is None


def test_client_tls_modes_plain_strict_and_legacy_opt_in(tmp_path: Path) -> None:
    plain = ADClient(ADClientConfig("ldap://dc.local:389", "corp.local", "dc=corp,dc=local"))
    assert plain.use_ssl is False
    assert plain.tls_config is None

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("placeholder-ca", encoding="utf-8")
    strict = ADClient(
        ADClientConfig(
            "ldaps://dc.local:636",
            "corp.local",
            "dc=corp,dc=local",
            tls_verify=True,
            ca_cert_path=str(ca_file),
        )
    )
    assert strict.use_ssl is True
    assert strict.tls_config is not None
    assert strict.tls_config.validate == ssl.CERT_REQUIRED

    legacy = ADClient(
        ADClientConfig(
            "ldaps://dc.local:636",
            "corp.local",
            "dc=corp,dc=local",
            tls_allow_insecure_legacy=True,
        )
    )
    assert legacy.tls_config is not None
    assert legacy.tls_config.validate == ssl.CERT_NONE


def test_authenticate_rejects_empty_credentials_without_network() -> None:
    client = ADClient(ADClientConfig("ldap://127.0.0.1:1", "corp.local", "dc=corp,dc=local"))
    assert client.authenticate_and_get_groups("", "fake-pass-123") is None
    assert client.authenticate_and_get_groups("   ", "fake-pass-123") is None
    assert client.authenticate_and_get_groups("user", "") is None
    assert client.authenticate_and_get_groups("@corp.local", "fake-pass-123") is None


@patch("ad_jwt_bridge.ldap_service.client.Connection")
@patch("ad_jwt_bridge.ldap_service.client.Server")
def test_authenticate_success_escapes_ldap_filter_and_parses_entries(
    mock_server: MagicMock,
    mock_connection: MagicMock,
) -> None:
    mock_conn = MagicMock()
    mock_connection.return_value = mock_conn
    mock_conn.entries = [
        SimpleNamespace(
            entry_attributes_as_dict={
                "displayName": ["Usuario Especial"],
                "memberOf": [
                    "CN=Admins,OU=Users,DC=mock,DC=local",
                    r"CN=Ventas\, Norte,OU=Users,DC=mock,DC=local",
                    "MALFORMED_DN",
                ],
            }
        )
    ]

    client = ADClient(
        ADClientConfig("ldap://mock:389", "mock.local", "dc=mock,dc=local", timeout=7)
    )
    injected_user = "alice)(|(sAMAccountName=*"
    result = client.authenticate_and_get_groups(injected_user, "fake-pass-123456")

    assert result is not None
    assert result.username == injected_user
    assert result.display_name == "Usuario Especial"
    assert result.groups == ("Admins", "Ventas, Norte")

    mock_server.assert_called_once_with(
        "ldap://mock:389",
        get_info=NONE,
        connect_timeout=7,
        tls=None,
    )
    mock_connection.assert_called_once_with(
        mock_server.return_value,
        user=f"{injected_user}@mock.local",
        password="fake-pass-123456",
        auto_bind=True,
        receive_timeout=7,
    )
    search_kwargs = mock_conn.search.call_args.kwargs
    assert r"\29\28|\28sAMAccountName=\2a" in search_kwargs["search_filter"]
    mock_conn.unbind.assert_called_once()


@patch("ad_jwt_bridge.ldap_service.client.Connection")
@patch("ad_jwt_bridge.ldap_service.client.Server")
def test_authenticate_handles_empty_entries_and_attribute_fallback_and_unbinds_on_error(
    mock_server: MagicMock,
    mock_connection: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = ADClient(ADClientConfig("ldap://mock:389", "mock.local", "dc=mock,dc=local"))

    # Caso 1: entries vacío -> fallback username, grupos vacíos
    conn_empty = MagicMock()
    conn_empty.entries = []
    mock_connection.return_value = conn_empty
    res_empty = client.authenticate_and_get_groups("jdoe", "fake-pass-123")
    assert res_empty is not None
    assert res_empty.display_name == "jdoe"
    assert res_empty.groups == ()
    conn_empty.unbind.assert_called_once()

    # Caso 2: entry con atributos tipo objeto (sin entry_attributes_as_dict) y valor escalar
    conn_obj = MagicMock()
    conn_obj.entries = [
        SimpleNamespace(
            displayName=SimpleNamespace(values=["Obj Display"]),
            memberOf="CN=SingleGroup,DC=mock,DC=local",
        )
    ]
    mock_connection.return_value = conn_obj
    res_obj = client.authenticate_and_get_groups("jdoe", "fake-pass-123")
    assert res_obj is not None
    assert res_obj.display_name == "Obj Display"
    assert res_obj.groups == ("SingleGroup",)

    # Caso 3: search lanza LDAPException -> unbind() DEBE ejecutarse en finally y sanitizar log
    conn_err = MagicMock()
    conn_err.search.side_effect = LDAPException("Bind/search error")
    mock_connection.return_value = conn_err
    with caplog.at_level(logging.WARNING, logger="ad_jwt_bridge.ldap"):
        assert client.authenticate_and_get_groups("eve\ninjected", "fake-secret-never-log") is None
    conn_err.unbind.assert_called_once()
    assert "fake-secret-never-log" not in caplog.text
    assert "\n" not in caplog.records[-1].getMessage()

    # Caso 4: LDAPSocketOpenError -> lanza ADConnectionError
    mock_connection.side_effect = LDAPSocketOpenError("Timeout simulado")
    with pytest.raises(ADConnectionError):
        client.authenticate_and_get_groups("jdoe", "fake-pass-123")


def test_real_tcp_tarpit_socket_enforces_receive_timeout_in_real_world() -> None:
    """Abre un socket TCP real que acepta y nunca responde: verifica corte real por AD_TIMEOUT."""
    tarpit = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tarpit.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tarpit.bind(("127.0.0.1", 0))
    port = tarpit.getsockname()[1]
    tarpit.listen(1)
    stop_event = threading.Event()
    accepted: list[socket.socket] = []

    def _hold_open() -> None:
        tarpit.settimeout(5.0)
        try:
            conn, _ = tarpit.accept()
            accepted.append(conn)
            stop_event.wait(5.0)
        except OSError:
            return

    worker = threading.Thread(target=_hold_open, daemon=True)
    worker.start()
    try:
        client = ADClient(
            ADClientConfig(
                server_uri=f"ldap://127.0.0.1:{port}",
                domain="mock.local",
                search_base="dc=mock,dc=local",
                timeout=1,
            )
        )
        started = time.monotonic()
        with pytest.raises(ADConnectionError):
            client.authenticate_and_get_groups("jdoe", "fake-pass-123456")
        elapsed = time.monotonic() - started
        assert 0.8 <= elapsed < 3.5, f"Timeout real fuera de rango esperado: {elapsed:.2f}s"
    finally:
        stop_event.set()
        for sock in accepted:
            sock.close()
        tarpit.close()
        worker.join(timeout=2.0)
