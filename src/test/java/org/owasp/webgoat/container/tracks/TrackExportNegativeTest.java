/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.tracks;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.owasp.webgoat.container.users.WebGoatUser;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Pruebas negativas de {@code POST /service/admin/tracks/export}. Se ejecutan con la configuración
 * de seguridad real de WebGoat, y cada una falla si se quita el control que verifica.
 */
class TrackExportNegativeTest extends LessonTest {

  private static final String VALID =
      """
      {"title": "Taller", "lessons": ["SqlInjection"]}""";

  @BeforeEach
  void setUpSecurity() {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  @Test
  @DisplayName("control positivo: un administrador con datos válidos sí puede exportar")
  void adminCanExport() throws Exception {
    mockMvc
        .perform(export(VALID).with(admin()))
        .andExpect(status().isOk())
        .andExpect(content().string(containsString("- SqlInjection")));
  }

  @Test
  @DisplayName("autorización: un usuario normal recibe 403")
  void regularUserIsForbidden() throws Exception {
    mockMvc
        .perform(export(VALID).with(account(WebGoatUser.ROLE_USER)))
        .andExpect(status().isForbidden())
        .andExpect(content().string(not(containsString("SqlInjection"))));
  }

  @Test
  @DisplayName("autenticación: una petición sin sesión recibe 401")
  void anonymousIsUnauthorized() throws Exception {
    mockMvc
        .perform(export(VALID).with(anonymous()))
        .andExpect(status().isUnauthorized())
        .andExpect(content().string(not(containsString("SqlInjection"))));
  }

  @Test
  @DisplayName("validación: un título de más de 80 caracteres se rechaza")
  void tooLongTitleIsRejected() throws Exception {
    var body =
        """
        {"title": "%s", "lessons": ["SqlInjection"]}"""
            .formatted("a".repeat(TrackFile.MAX_TITLE + 1));

    mockMvc
        .perform(export(body).with(admin()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("too.long"));
  }

  @Test
  @DisplayName("errores: un fallo interno da un 400 con un código, sin detalles técnicos")
  void errorDoesNotLeakDetails() throws Exception {
    mockMvc
        .perform(export("{}").with(admin()))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.length()").value(1))
        .andExpect(jsonPath("$.error").value("title"))
        .andExpect(content().string(not(containsString("Exception"))))
        .andExpect(content().string(not(containsString("org.owasp"))));
  }

  /** La cabecera hace que WebGoat conteste 401 en vez de redirigir a la página de acceso. */
  private static MockHttpServletRequestBuilder export(String body) {
    return post(TrackAdminController.URL_EXPORT)
        .header("X-Requested-With", "XMLHttpRequest")
        .contentType(MediaType.APPLICATION_JSON)
        .content(body);
  }

  private static RequestPostProcessor admin() {
    return account(WebGoatUser.ROLE_ADMIN);
  }

  private static RequestPostProcessor account(String role) {
    return user("persona").authorities(new SimpleGrantedAuthority(role));
  }
}
