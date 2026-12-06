#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  TEST_TMP="$(mktemp -d)"
  SCRIPT="${BATS_TEST_DIRNAME}/../../setup_certs.sh"
}

teardown() {
  rm -rf "${TEST_TMP}"
}

@test "setup_certs.sh tiene permiso de ejecución y muestra ayuda" {
  [ -x "${SCRIPT}" ]
  run "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Uso:"* ]]
}

@test "genera clave RSA 2048 válida con permisos 600 y directorio 700" {
  run "${SCRIPT}" --output-dir "${TEST_TMP}/certs"
  [ "${status}" -eq 0 ]
  [ -f "${TEST_TMP}/certs/private_key.pem" ]
  [ -s "${TEST_TMP}/certs/private_key.pem" ]

  dir_perm="$(stat -c '%a' "${TEST_TMP}/certs")"
  file_perm="$(stat -c '%a' "${TEST_TMP}/certs/private_key.pem")"
  [ "${dir_perm}" = "700" ]
  [ "${file_perm}" = "600" ]

  run openssl rsa -in "${TEST_TMP}/certs/private_key.pem" -check -noout
  [ "${status}" -eq 0 ]
}

@test "es idempotente y preserva la huella SHA-256 en ejecuciones sucesivas" {
  run "${SCRIPT}" --output-dir "${TEST_TMP}/certs"
  [ "${status}" -eq 0 ]
  first_hash="$(sha256sum "${TEST_TMP}/certs/private_key.pem" | awk '{print $1}')"

  run "${SCRIPT}" --output-dir "${TEST_TMP}/certs"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Omitiendo generación"* ]]
  second_hash="$(sha256sum "${TEST_TMP}/certs/private_key.pem" | awk '{print $1}')"
  [ "${first_hash}" = "${second_hash}" ]
}

@test "exporta clave pública coincidente con --export-public" {
  run "${SCRIPT}" --output-dir "${TEST_TMP}/certs" --export-public
  [ "${status}" -eq 0 ]
  [ -f "${TEST_TMP}/certs/public_key.pem" ]

  priv_mod="$(openssl rsa -in "${TEST_TMP}/certs/private_key.pem" -modulus -noout)"
  pub_mod="$(openssl rsa -pubin -in "${TEST_TMP}/certs/public_key.pem" -modulus -noout)"
  [ "${priv_mod}" = "${pub_mod}" ]
}

@test "recupera correctamente ante un archivo private_key.pem vacío de 0 bytes" {
  mkdir -p "${TEST_TMP}/certs"
  : >"${TEST_TMP}/certs/private_key.pem"

  run "${SCRIPT}" --output-dir "${TEST_TMP}/certs"
  [ "${status}" -eq 0 ]
  run openssl rsa -in "${TEST_TMP}/certs/private_key.pem" -check -noout
  [ "${status}" -eq 0 ]
}

@test "rechaza clave corrupta existente y tamaños de clave inseguros" {
  mkdir -p "${TEST_TMP}/certs"
  printf 'basura-no-pem\n' >"${TEST_TMP}/certs/private_key.pem"

  run "${SCRIPT}" --output-dir "${TEST_TMP}/certs"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"no es una clave RSA válida"* ]]

  run "${SCRIPT}" --output-dir "${TEST_TMP}/certs2" --bits 1024
  [ "${status}" -ne 0 ]
}
