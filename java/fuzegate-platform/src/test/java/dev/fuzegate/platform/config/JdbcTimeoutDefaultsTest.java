package dev.fuzegate.platform.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Plan PHASE 6 (FG-024): the shared defaults bound every JDBC call. */
@Tag("AT-PLAN-06")
class JdbcTimeoutDefaultsTest {

  @Test
  void theSharedDefaultsSetDriverTimeouts() throws Exception {
    String yaml;
    try (InputStream in =
        JdbcTimeoutDefaultsTest.class.getResourceAsStream("/fuzegate-platform.yaml")) {
      assertThat(in).isNotNull();
      yaml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
    assertThat(yaml)
        .contains("data-source-properties:")
        .contains("socketTimeout: 120")
        .contains("connectTimeout: 5")
        .contains("tcpKeepAlive: true");
  }
}
