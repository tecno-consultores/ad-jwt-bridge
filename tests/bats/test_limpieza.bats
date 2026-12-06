#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  TEST_TMP="$(mktemp -d)"
  REPO_SRC="${BATS_TEST_DIRNAME}/../.."
  mkdir -p "${TEST_TMP}/scripts"
  cp "${REPO_SRC}/scripts/limpieza.sh" "${TEST_TMP}/scripts/limpieza.sh"
  chmod +x "${TEST_TMP}/scripts/limpieza.sh"
}

teardown() {
  rm -rf "${TEST_TMP}"
}

@test "scripts/limpieza.sh es ejecutable, no exige root y muestra ayuda sin TERM" {
  [ -x "${REPO_SRC}/scripts/limpieza.sh" ]
  run env -u TERM bash "${TEST_TMP}/scripts/limpieza.sh" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Uso:"* ]]
}

@test "rechaza --docker-prune sin confirmación --yes" {
  run bash "${TEST_TMP}/scripts/limpieza.sh" --docker-prune
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"--yes"* ]]
}

@test "limpia cachés técnicas preservando certs/private_key.pem y .env sin sudo" {
  mkdir -p "${TEST_TMP}/.pytest_cache" "${TEST_TMP}/.mypy_cache" "${TEST_TMP}/src/__pycache__" "${TEST_TMP}/certs"
  printf 'dummy-cache' >"${TEST_TMP}/.coverage"
  printf 'dummy-pyc' >"${TEST_TMP}/src/__pycache__/mod.pyc"
  printf 'PRIVKEY-KEEP' >"${TEST_TMP}/certs/private_key.pem"
  printf 'AD_URL=ldap://keep' >"${TEST_TMP}/.env"

  run bash "${TEST_TMP}/scripts/limpieza.sh" --quiet
  [ "${status}" -eq 0 ]

  [ ! -d "${TEST_TMP}/.pytest_cache" ]
  [ ! -d "${TEST_TMP}/.mypy_cache" ]
  [ ! -d "${TEST_TMP}/src/__pycache__" ]
  [ ! -f "${TEST_TMP}/.coverage" ]
  [ -f "${TEST_TMP}/certs/private_key.pem" ]
  [ -f "${TEST_TMP}/.env" ]
}
