# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Servidor RFC 4511 LDAPv3 / LDAPS real en TCP+TLS para integración sin mocks."""

from __future__ import annotations

import datetime
import ipaddress
import os
import socket
import ssl
import threading
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from ldap3.protocol.rfc4511 import (
    LDAPDN,
    AttributeDescription,
    AttributeValue,
    BindResponse,
    LDAPMessage,
    LDAPString,
    MessageID,
    PartialAttribute,
    PartialAttributeList,
    ProtocolOp,
    ResultCode,
    SearchResultDone,
    SearchResultEntry,
    Vals,
)
from ldap3.utils.asn1 import encode as ldap_encode


@dataclass(frozen=True)
class MockDirectoryUser:
    """Usuario de prueba en el directorio LDAP efímero."""

    sam_account: str
    upn: str
    password: str
    dn: str
    display_name: str | None
    member_of: tuple[str, ...]
    delay_seconds: float = 0.0


DIRECTORY_USERS: dict[str, MockDirectoryUser] = {
    "jdoe@dominio.local": MockDirectoryUser(
        sam_account="jdoe",
        upn="jdoe@dominio.local",
        password="fake-ad-pass-123456",
        dn="CN=Juan Doe,OU=Users,DC=dominio,DC=local",
        display_name="Juan Doe",
        member_of=(
            "CN=Admins,OU=Groups,DC=dominio,DC=local",
            r"CN=TI\, Soporte,OU=Groups,DC=dominio,DC=local",
        ),
    ),
    "nogroups@dominio.local": MockDirectoryUser(
        sam_account="nogroups",
        upn="nogroups@dominio.local",
        password="fake-nogroups-123456",
        dn="CN=No Groups,OU=Users,DC=dominio,DC=local",
        display_name=None,
        member_of=(),
    ),
    "slowuser@dominio.local": MockDirectoryUser(
        sam_account="slowuser",
        upn="slowuser@dominio.local",
        password="fake-slow-pass-123456",
        dn="CN=Slow User,OU=Users,DC=dominio,DC=local",
        display_name="Slow User",
        member_of=(),
        delay_seconds=4.0,
    ),
}


def _read_ber_length(data: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(data):
        return None
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    num_bytes = first & 0x7F
    if pos + num_bytes > len(data):
        return None
    length = int.from_bytes(data[pos : pos + num_bytes], "big")
    return length, pos + num_bytes


def _read_tlv(data: bytes, pos: int = 0) -> tuple[int, bytes, int] | None:
    if pos >= len(data):
        return None
    tag = data[pos]
    parsed_len = _read_ber_length(data, pos + 1)
    if parsed_len is None:
        return None
    length, val_start = parsed_len
    val_end = val_start + length
    if val_end > len(data):
        return None
    return tag, data[val_start:val_end], val_end


def _iter_tlvs(payload: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(payload):
        parsed = _read_tlv(payload, pos)
        if parsed is None:
            break
        tag, val, pos = parsed
        items.append((tag, val))
    return items


def generate_tls_bundle(cert_dir: Path) -> tuple[Path, Path, Path]:
    """Genera una CA efímera y un certificado de servidor válido para ldap-test/localhost."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.UTC)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QA Test AD CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ldap-test")])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("ldap-test"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
    )
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = cert_dir / "ca.crt"
    srv_cert_path = cert_dir / "server.crt"
    srv_key_path = cert_dir / "server.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return ca_path, srv_cert_path, srv_key_path


def _encode_bind_response(message_id: int, code: int, diag: str = "") -> bytes:
    resp = BindResponse()
    resp["resultCode"] = ResultCode(code)
    resp["matchedDN"] = LDAPDN("")
    resp["diagnosticMessage"] = LDAPString(diag)
    op = ProtocolOp()
    op["bindResponse"] = resp
    msg = LDAPMessage()
    msg["messageID"] = MessageID(message_id)
    msg["protocolOp"] = op
    return bytes(ldap_encode(msg))


def _encode_search_entry(message_id: int, user: MockDirectoryUser) -> bytes:
    entry = SearchResultEntry()
    entry["object"] = LDAPDN(user.dn)
    attrs = PartialAttributeList()
    idx = 0
    if user.display_name is not None:
        pa = PartialAttribute()
        pa["type"] = AttributeDescription("displayName")
        vals = Vals()
        vals[0] = AttributeValue(user.display_name.encode("utf-8"))
        pa["vals"] = vals
        attrs[idx] = pa
        idx += 1
    if user.member_of:
        pa_m = PartialAttribute()
        pa_m["type"] = AttributeDescription("memberOf")
        vals_m = Vals()
        for pos, group_dn in enumerate(user.member_of):
            vals_m[pos] = AttributeValue(group_dn.encode("utf-8"))
        pa_m["vals"] = vals_m
        attrs[idx] = pa_m
    entry["attributes"] = attrs
    op = ProtocolOp()
    op["searchResEntry"] = entry
    msg = LDAPMessage()
    msg["messageID"] = MessageID(message_id)
    msg["protocolOp"] = op
    return bytes(ldap_encode(msg))


def _encode_search_done(message_id: int) -> bytes:
    done = SearchResultDone()
    done["resultCode"] = ResultCode(0)
    done["matchedDN"] = LDAPDN("")
    done["diagnosticMessage"] = LDAPString("")
    op = ProtocolOp()
    op["searchResDone"] = done
    msg = LDAPMessage()
    msg["messageID"] = MessageID(message_id)
    msg["protocolOp"] = op
    return bytes(ldap_encode(msg))


def _match_equality_tlv(val: bytes) -> str | None:
    pair = _iter_tlvs(val)
    if len(pair) < 2:
        return None
    attr_name = pair[0][1].decode("utf-8", errors="ignore").lower()
    if attr_name == "samaccountname":
        return pair[1][1].decode("utf-8", errors="ignore")
    return None


def _extract_sam_from_filter_tlv(tag: int, val: bytes) -> str | None:
    if tag == 0xA3:  # equalityMatch
        return _match_equality_tlv(val)
    if tag not in {0xA0, 0xA1}:  # AND / OR
        return None
    for child_tag, child_val in _iter_tlvs(val):
        found = _extract_sam_from_filter_tlv(child_tag, child_val)
        if found is not None:
            return found
    return None


def _handle_bind(message_id: int, payload: bytes) -> bytes:
    fields = _iter_tlvs(payload)
    if len(fields) < 3:
        return _encode_bind_response(message_id, 49, "Malformed bind")
    upn = fields[1][1].decode("utf-8", errors="ignore").strip().lower()
    password = fields[2][1].decode("utf-8", errors="ignore")
    user = DIRECTORY_USERS.get(upn)
    if user is None or user.password != password:
        return _encode_bind_response(message_id, 49, "Invalid credentials")
    if user.delay_seconds > 0:
        threading.Event().wait(user.delay_seconds)
    return _encode_bind_response(message_id, 0)


def _handle_search(message_id: int, payload: bytes) -> bytes:
    fields = _iter_tlvs(payload)
    sam = _extract_sam_from_filter_tlv(fields[6][0], fields[6][1]) if len(fields) >= 7 else None
    chunks: list[bytes] = []
    if sam is not None:
        for user in DIRECTORY_USERS.values():
            if user.sam_account.lower() == sam.lower():
                chunks.append(_encode_search_entry(message_id, user))
                break
    chunks.append(_encode_search_done(message_id))
    return b"".join(chunks)


def _dispatch_message(conn: socket.socket, msg_payload: bytes) -> bool:
    parts = _iter_tlvs(msg_payload)
    if len(parts) < 2:
        return False
    msg_id = int.from_bytes(parts[0][1], "big")
    op_tag, op_val = parts[1]
    if op_tag == 0x60:  # BindRequest
        conn.sendall(_handle_bind(msg_id, op_val))
    elif op_tag == 0x63:  # SearchRequest
        conn.sendall(_handle_search(msg_id, op_val))
    elif op_tag == 0x42:  # UnbindRequest
        return False
    return True


def _drain_buffer(conn: socket.socket, buffer: bytes) -> tuple[bytes, bool]:
    while buffer:
        parsed = _read_tlv(buffer, 0)
        if parsed is None:
            return buffer, True
        _, msg_val, next_pos = parsed
        buffer = buffer[next_pos:]
        if not _dispatch_message(conn, msg_val):
            return b"", False
    return buffer, True


def _serve_client(conn: socket.socket) -> None:
    buffer = b""
    try:
        conn.settimeout(10.0)
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buffer, keep_open = _drain_buffer(conn, buffer + chunk)
            if not keep_open:
                return
    except OSError:
        return
    finally:
        conn.close()


def _accept_loop(sock: socket.socket, tls_ctx: ssl.SSLContext | None) -> None:
    while True:
        try:
            client_sock, _ = sock.accept()
        except OSError:
            return
        if tls_ctx is not None:
            try:
                client_sock = tls_ctx.wrap_socket(client_sock, server_side=True)
            except (ssl.SSLError, OSError):
                client_sock.close()
                continue
        threading.Thread(target=_serve_client, args=(client_sock,), daemon=True).start()


def main() -> None:
    """Inicia listener LDAP (3389) y LDAPS (3636) en el contenedor efímero."""
    host = os.getenv("LDAP_HOST", "0.0.0.0")  # noqa: S104
    ldap_port = int(os.getenv("LDAP_PORT", "3389"))
    ldaps_port = int(os.getenv("LDAPS_PORT", "3636"))
    cert_dir = Path(os.getenv("LDAP_CERT_DIR", "/tmp/ldap-certs"))  # noqa: S108

    _, srv_cert, srv_key = generate_tls_bundle(cert_dir)
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))

    plain_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    plain_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    plain_sock.bind((host, ldap_port))
    plain_sock.listen(32)

    tls_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tls_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tls_sock.bind((host, ldaps_port))
    tls_sock.listen(32)

    threading.Thread(target=_accept_loop, args=(plain_sock, None), daemon=True).start()
    threading.Thread(target=_accept_loop, args=(tls_sock, tls_ctx), daemon=True).start()
    print(
        f"LDAP/LDAPS test server listening on {host}:{ldap_port} and {host}:{ldaps_port}",
        flush=True,
    )
    threading.Event().wait()


if __name__ == "__main__":
    main()
