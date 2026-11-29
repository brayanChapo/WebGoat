/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.jwt;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.WithWebGoatUser;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Lab 2 — Pruebas negativas sobre {@link JWTRefreshEndpoint}.
 *
 * <p>Endpoint bajo prueba: {@code /JWT/refresh/*}
 *
 * <p>Cuatro controles verificados:
 * <ol>
 *   <li><b>Autenticación</b>: las rutas protegidas requieren cabecera Authorization válida.
 *   <li><b>Autorización</b>: solo el usuario "Tom" puede superar el checkout; otros son rechazados.
 *   <li><b>Validación de entradas</b>: credenciales incorrectas o cuerpo nulo devuelven 4xx, nunca 500.
 *   <li><b>Manejo de errores</b>: tokens expirados/alterados producen mensaje estructurado sin stack trace.
 * </ol>
 *
 * <p>Cómo verificar que el control existe:
 * cada prueba afirma un comportamiento de seguridad; si se elimina el control correspondiente
 * en {@link JWTRefreshEndpoint} (p. ej., se borra la verificación de {@code Authorization} o se
 * acepta cualquier usuario en checkout), la prueba falla con estado HTTP o contenido inesperado.
 */
@WithWebGoatUser
public class JWTRefreshEndpointNegativeTest extends LessonTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  // JWT de Tom firmado con la clave original hardcodeada (ya corregida), expirado en 2018.
  // Sirve para probar que un token expirado no otorga acceso.
  private static final String EXPIRED_TOM_TOKEN =
      "eyJhbGciOiJIUzUxMiJ9"
          + ".eyJpYXQiOjE1MjYxMzE0MTEsImV4cCI6MTUyNjIxNzgxMSwiYWRtaW4iOiJmYWxzZSIsInVzZXIiOiJUb20ifQ"
          + ".DCoaq9zQkyDH25EcVWKcdbyVfUL4c9D4jRvsqOqvi9iAd4QuqmKcchfbU8FNzeBNF9tLeFXHZLU4yRkq-bjm7Q";

  // JWT con firma alterada (último byte cambiado): simula token manipulado.
  private static final String TAMPERED_TOKEN =
      "eyJhbGciOiJIUzUxMiJ9"
          + ".eyJpLXQiOjE1MjYxMzE0MTEsImV4cCI6MTUyNjIxNzgxMSwiYWRtaW4iOiJmYWxzZSIsInVzZXIiOiJUb20ifQ"
          + ".DCoaq9zQkyDH25EcVWKcdbyVfUL4c9D4jRvsqOqvi9iAd4QuqmKcchfbU8FNzeBNF9tLeFXHZLU4yRkq-bjm7X";

  @BeforeEach
  void setup() {
    this.mockMvc = MockMvcBuilders.webAppContextSetup(this.wac).build();
  }

  // =========================================================================
  // CONTROL 1 — AUTENTICACIÓN
  // Control verificado: el endpoint /JWT/refresh/checkout exige cabecera
  // "Authorization: Bearer <token>". Sin ella debe responder 401.
  // Si se elimina la validación (p. ej., se borra el `if (token == null)` del
  // método checkout()), este test falla porque el endpoint respondería 200.
  // =========================================================================

  @Test
  @DisplayName("[Autenticación] checkout sin cabecera Authorization → 401")
  void autenticacion_checkoutSinToken_retorna401() throws Exception {
    mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/refresh/checkout"))
        .andExpect(status().isUnauthorized());
  }

  @Test
  @DisplayName("[Autenticación] newToken sin cabecera Authorization → 401")
  void autenticacion_newTokenSinToken_retorna401() throws Exception {
    mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/refresh/newToken"))
        .andExpect(status().isUnauthorized());
  }

  // =========================================================================
  // CONTROL 2 — AUTORIZACIÓN
  // Control verificado: el endpoint /JWT/refresh/checkout solo otorga éxito
  // cuando el claim "user" del JWT es "Tom". Cualquier otro usuario (aquí
  // Jerry con un token válido y vigente) debe recibir mensaje de fallo.
  // Si se elimina la comprobación `if ("Tom".equals(user))` en checkout(),
  // cualquier usuario autenticado podría completar la lección → test falla.
  // =========================================================================

  @Test
  @DisplayName("[Autorización] usuario Jerry autenticado no puede hacer checkout como Tom")
  void autorizacion_usuarioJerryNoEsTom_checkoutFalla() throws Exception {
    // Paso 1: obtener token válido para Jerry
    var loginBody = MAPPER.writeValueAsString(Map.of("user", "Jerry", "password", JWTRefreshEndpoint.PASSWORD));
    var loginResult = mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/refresh/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content(loginBody))
        .andExpect(status().isOk())
        .andReturn();

    @SuppressWarnings("unchecked")
    Map<String, String> tokens = MAPPER.readValue(
        loginResult.getResponse().getContentAsString(), Map.class);
    String jerryToken = tokens.get("access_token");

    // Paso 2: intentar checkout con el token de Jerry → la lección NO debe completarse
    mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/refresh/checkout")
            .header("Authorization", "Bearer " + jerryToken))
        .andExpect(status().isOk())
        // El control de autorización rechaza a Jerry: lessonCompleted debe ser false
        .andExpect(jsonPath("$.lessonCompleted").value(false));
  }

  // =========================================================================
  // CONTROL 3 — VALIDACIÓN DE ENTRADAS
  // Control verificado: el endpoint /JWT/refresh/login debe rechazar
  // credenciales incorrectas con 401, nunca con 500.
  // Si se elimina la validación de credenciales (p. ej., se acepta cualquier
  // contraseña), el endpoint devolvería 200 → test falla.
  // También verifica que cuerpo nulo (sin JSON) no produce NullPointerException.
  // =========================================================================

  @Test
  @DisplayName("[Validación] credenciales incorrectas → 401, no 500")
  void validacion_credencialesIncorrectas_retorna401() throws Exception {
    var body = MAPPER.writeValueAsString(Map.of("user", "Jerry", "password", "clave_incorrecta"));
    mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/refresh/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content(body))
        .andExpect(status().isUnauthorized());
  }

  @Test
  @DisplayName("[Validación] cuerpo nulo en login → 401, no 500 ni NullPointerException")
  void validacion_cuerpoNuloEnLogin_retorna4xxNunca500() throws Exception {
    mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/refresh/login"))
        // Debe responder 4xx (401 según implementación actual) — nunca 5xx
        .andExpect(status().is4xxClientError());
  }

  // =========================================================================
  // CONTROL 4 — MANEJO DE ERRORES
  // Control verificado: tokens expirados o con firma inválida deben producir
  // una respuesta estructurada (JSON con campo "output" o "feedback")
  // sin stack trace en el body ni código 500.
  // Si se elimina el bloque catch(JwtException) en checkout(), una excepción
  // no capturada propagaría un 500 con stack trace → test falla.
  // =========================================================================

  @Test
  @DisplayName("[Manejo de errores] token con firma inválida → feedback estructurado, sin 500")
  void manejoErrores_tokenFirmaInvalida_retornaMensajeEstructurado() throws Exception {
    // Nota: tras el fix del Lab 1, JWT_PASSWORD es aleatorio. Los tokens firmados con la
    // clave anterior ("bm5n3SkxCX4kKRy4") ahora fallan con JwtException (firma incorrecta),
    // capturada por catch(JwtException) → respuesta JSON con "feedback", sin stack trace ni 500.
    mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/refresh/checkout")
            .header("Authorization", "Bearer " + EXPIRED_TOM_TOKEN))
        .andExpect(status().isOk())
        // JwtException capturada → siempre devuelve feedback "jwt-invalid-token"
        .andExpect(jsonPath("$.feedback").exists())
        .andExpect(jsonPath("$.feedback", not(containsString("Exception"))))
        .andExpect(jsonPath("$.feedback", not(containsString("at org.owasp"))));
  }

  @Test
  @DisplayName("[Manejo de errores] token con firma alterada → feedback de token inválido, sin 500")
  void manejoErrores_tokenAlterado_retornaMensajeEstructurado() throws Exception {
    mockMvc
        .perform(MockMvcRequestBuilders.post("/JWT/refresh/checkout")
            .header("Authorization", "Bearer " + TAMPERED_TOKEN))
        .andExpect(status().isOk())
        // JwtException capturada: el endpoint responde con feedback "jwt-invalid-token"
        .andExpect(jsonPath("$.feedback").exists())
        .andExpect(jsonPath("$.feedback", not(containsString("Exception"))));
  }
}
