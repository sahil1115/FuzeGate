package dev.fuzegate.control.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.platform.config.DeploymentEnvironment;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** The console's one allowed origin is exact, and plain http is only loopback in DEV/CI. */
@Tag("AT-FC-03")
class ConsoleOriginTest {

  @Test
  void onlyAnExactHttpsOriginOrLoopbackHttpInDevelopmentIsAccepted() {
    assertThat(
            ConsoleConfiguration.origin(
                "https://console.fuzegate.test", DeploymentEnvironment.PRODUCTION))
        .isEqualTo("https://console.fuzegate.test");
    assertThat(ConsoleConfiguration.origin("http://localhost:5173", DeploymentEnvironment.CI))
        .isEqualTo("http://localhost:5173");
    for (String bad :
        List.of(
            "http://localhost:5173",
            "http://console.fuzegate.test",
            "https://console.fuzegate.test/",
            "https://console.fuzegate.test/app",
            "https://user@console.fuzegate.test",
            "https://console.fuzegate.test?x=1",
            "https://console.fuzegate.test#f",
            "javascript:alert(1)",
            "*",
            "null")) {
      assertThatThrownBy(() -> ConsoleConfiguration.origin(bad, DeploymentEnvironment.PRODUCTION))
          .as(bad)
          .isInstanceOf(IllegalStateException.class)
          .hasMessageStartingWith("FG-CFG-CONSOLE-ORIGIN");
    }
    assertThatThrownBy(
            () -> ConsoleConfiguration.origin("http://evil.test:5173", DeploymentEnvironment.CI))
        .isInstanceOf(IllegalStateException.class);
  }
}
