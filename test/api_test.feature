# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

Feature: Validación BDD de Caja Negra de AD JWT Bridge (FastAPI + LDAP + JWKS)

  Background:
    * def envBaseUrl = java.lang.System.getenv('API_BASE_URL')
    * url karate.properties['api.base.url'] || karate.properties['API_BASE_URL'] || envBaseUrl || 'http://api:8000'

  Scenario: 1. Healthcheck y cabeceras de seguridad OSHP
    Given path '/health'
    When method get
    Then status 200
    And match response.status == 'healthy'
    And match response.service == 'ad-jwt-bridge'
    And match header x-content-type-options == 'nosniff'
    And match header x-frame-options == 'DENY'

  Scenario: 2. Readiness con keyring RSA cargado
    Given path '/ready'
    When method get
    Then status 200
    And match response.status == 'ready'
    And match response.jwks_keys_loaded == 1
    And match response.active_kid == '#string'

  Scenario: 3. Métricas RED expuestas en formato Prometheus
    Given path '/metrics'
    When method get
    Then status 200
    And match response contains 'http_requests_total'

  Scenario: 4. Endpoint público JWKS con clave RSA RS256 y kid RFC 7638
    Given path '/.well-known/jwks.json'
    When method get
    Then status 200
    And match response.keys == '#[1]'
    And match response.keys[0].kty == 'RSA'
    And match response.keys[0].alg == 'RS256'
    And match response.keys[0].use == 'sig'
    And match response.keys[0].kid == '#string'
    And match response.keys[0].n == '#string'
    And match response.keys[0].e == 'AQAB'

  Scenario: 5. Emisión de token Service-to-Service válida con Cache-Control no-store
    Given path '/token'
    And form field grant_type = 'client_credentials'
    And form field client_id = 'qa-service-client'
    And form field client_secret = 'fake-qa-service-secret-123456'
    When method post
    Then status 200
    And match response.access_token == '#string'
    And match response.token_type == 'bearer'
    And match response.expires_in == 7200
    And match header cache-control contains 'no-store'

  Scenario: 6. Rechazo 401 RFC 6749 para client_credentials inválido
    Given path '/token'
    And form field grant_type = 'client_credentials'
    And form field client_id = 'qa-service-client'
    And form field client_secret = 'fake-wrong-secret-000000'
    When method post
    Then status 401
    And match response.error == 'invalid_client'
    And match response.detail == '#string'

  Scenario: 7. Autenticación real de usuario contra contenedor LDAP efímero
    Given path '/token'
    And form field grant_type = 'password'
    And form field username = 'jdoe'
    And form field password = 'fake-ad-pass-123456'
    When method post
    Then status 200
    And match response.access_token == '#string'
    And match response.token_type == 'bearer'
    And match response.expires_in == 3600

  Scenario: 8. Rechazo 401 RFC 6749 para contraseña LDAP incorrecta
    Given path '/token'
    And form field grant_type = 'password'
    And form field username = 'jdoe'
    And form field password = 'fake-invalid-password'
    When method post
    Then status 401
    And match response.error == 'invalid_grant'

  Scenario: 9. Validación 400 RFC 6749 por campos faltantes y grant_type no soportado
    Given path '/token'
    And form field grant_type = 'password'
    And form field username = 'jdoe'
    When method post
    Then status 400
    And match response.error == 'invalid_request'

    Given path '/token'
    And form field grant_type = 'unsupported_grant'
    When method post
    Then status 400
    And match response.error == 'unsupported_grant_type'
