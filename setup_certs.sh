#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# setup_certs.sh - Generador atómico y endurecido de claves RSA para AD JWT Bridge

LC_ALL=C
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${CERT_DIR:-${SCRIPT_DIR}/certs}"
KEY_BITS="${RSA_KEY_BITS:-2048}"
EXPORT_PUBLIC=false

while [ "$#" -gt 0 ]; do
  case "$1" in
    --output-dir)
      [ "$#" -ge 2 ] || {
        echo "ERROR: --output-dir requiere una ruta." >&2
        exit 1
      }
      CERT_DIR="$2"
      shift 2
      ;;
    --bits)
      [ "$#" -ge 2 ] || {
        echo "ERROR: --bits requiere un entero (>= 2048)." >&2
        exit 1
      }
      KEY_BITS="$2"
      shift 2
      ;;
    --export-public)
      EXPORT_PUBLIC=true
      shift
      ;;
    -h | --help)
      echo "Uso: ./setup_certs.sh [--output-dir DIR] [--bits 2048|3072|4096] [--export-public]"
      exit 0
      ;;
    *)
      echo "ERROR: Opción no reconocida: $1" >&2
      exit 1
      ;;
  esac
done

case "${KEY_BITS}" in
  2048 | 3072 | 4096) ;;
  *)
    echo "ERROR: Tamaño de clave RSA no permitido (${KEY_BITS}). Usa 2048, 3072 o 4096." >&2
    exit 1
    ;;
esac

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: 'openssl' no está instalado en PATH." >&2
  exit 1
fi

umask 077
mkdir -p "${CERT_DIR}"
chmod 700 "${CERT_DIR}"

KEY_PATH="${CERT_DIR}/private_key.pem"
PUB_PATH="${CERT_DIR}/public_key.pem"

if [ -f "${KEY_PATH}" ] && [ -s "${KEY_PATH}" ]; then
  if ! openssl rsa -in "${KEY_PATH}" -check -noout >/dev/null 2>&1; then
    echo "ERROR: El archivo existente ${KEY_PATH} no es una clave RSA válida." >&2
    exit 1
  fi
  chmod 600 "${KEY_PATH}"
  echo "La clave RSA ya existe y es válida en ${KEY_PATH}. Omitiendo generación."
else
  TMP_KEY="$(mktemp "${CERT_DIR}/.private_key.pem.XXXXXX")"
  cleanup_tmp() {
    rm -f "${TMP_KEY}"
  }
  trap cleanup_tmp EXIT

  echo "Generando nueva clave RSA de ${KEY_BITS} bits..."
  openssl genrsa -out "${TMP_KEY}" "${KEY_BITS}" 2>/dev/null
  openssl rsa -in "${TMP_KEY}" -check -noout >/dev/null 2>&1
  chmod 600 "${TMP_KEY}"
  mv -f "${TMP_KEY}" "${KEY_PATH}"
  trap - EXIT
  echo "Clave generada y protegida (0600) en ${KEY_PATH}"
fi

if [ "${EXPORT_PUBLIC}" = true ]; then
  TMP_PUB="$(mktemp "${CERT_DIR}/.public_key.pem.XXXXXX")"
  openssl rsa -in "${KEY_PATH}" -pubout -out "${TMP_PUB}" 2>/dev/null
  chmod 644 "${TMP_PUB}"
  mv -f "${TMP_PUB}" "${PUB_PATH}"
  echo "Clave pública exportada en ${PUB_PATH}"
fi
