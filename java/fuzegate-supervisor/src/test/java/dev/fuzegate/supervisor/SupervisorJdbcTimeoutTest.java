package dev.fuzegate.supervisor;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/** Plan PHASE 6 (FG-007): the supervisor's kill path gives up on a silent database socket. */
@Tag("AT-PLAN-06")
class SupervisorJdbcTimeoutTest {

  /** No beans: only the supervisor's configuration files are loaded. */
  @Configuration(proxyBeanMethods = false)
  static class ConfigOnly {}

  @Test
  void theSupervisorSetsAShorterSocketTimeout() throws Exception {
    String yaml;
    try (InputStream in =
        SupervisorJdbcTimeoutTest.class.getResourceAsStream("/fuzegate-supervisor.yaml")) {
      assertThat(in).isNotNull();
      yaml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
    assertThat(yaml).contains("socketTimeout: 45").contains("connectTimeout: 5");
  }

  /**
   * The effective values, after the supervisor's file imports the shared defaults: the supervisor's
   * own settings must win, or the kill path silently gets the 120 s default (plan PHASE 6).
   */
  @Test
  void theSupervisorsOwnTimeoutWinsOverTheSharedDefault() {
    try (ConfigurableApplicationContext context =
        new SpringApplicationBuilder(ConfigOnly.class)
            .web(WebApplicationType.NONE)
            .properties("spring.config.name=fuzegate-supervisor")
            .run()) {
      Environment env = context.getEnvironment();
      String prefix = "spring.datasource.hikari.";
      assertThat(env.getProperty(prefix + "data-source-properties.socketTimeout")).isEqualTo("45");
      assertThat(env.getProperty(prefix + "data-source-properties.connectTimeout")).isEqualTo("5");
      assertThat(env.getProperty(prefix + "data-source-properties.tcpKeepAlive")).isEqualTo("true");
    }
  }
}
