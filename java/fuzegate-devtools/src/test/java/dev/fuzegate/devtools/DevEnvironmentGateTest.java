package dev.fuzegate.devtools;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Development-only task provisioning can never run in PILOT or PRODUCTION, nor without the explicit
 * switch (AT-TASK-07 Phase 3 part: production task creation/activation stays disabled).
 */
@Tag("AT-TASK-07")
class DevEnvironmentGateTest {

  @Test
  void refusesPilotProductionMissingOrUnknownEnvironments() {
    for (String env : new String[] {"PILOT", "PRODUCTION", "", "dev", "DEV ", "STAGING"}) {
      Map<String, String> vars =
          Map.of(DevEnvironmentGate.ENVIRONMENT, env, DevEnvironmentGate.FIXTURES_ENABLED, "true");
      if (env.strip().equals("DEV")) {
        continue;
      }
      assertThatThrownBy(() -> DevEnvironmentGate.require(vars))
          .as(env)
          .hasMessageContaining("FG-DEV-REFUSED");
    }
    assertThatThrownBy(() -> DevEnvironmentGate.require(Map.of()))
        .hasMessageContaining("FG-DEV-REFUSED");
  }

  @Test
  void requiresTheExplicitFixtureSwitch() {
    assertThatThrownBy(
            () -> DevEnvironmentGate.require(Map.of(DevEnvironmentGate.ENVIRONMENT, "CI")))
        .hasMessageContaining("must be explicitly true");
    assertThatThrownBy(
            () ->
                DevEnvironmentGate.require(
                    Map.of(
                        DevEnvironmentGate.ENVIRONMENT,
                        "CI",
                        DevEnvironmentGate.FIXTURES_ENABLED,
                        "yes")))
        .hasMessageContaining("must be explicitly true");
    assertThatCode(
            () ->
                DevEnvironmentGate.require(
                    Map.of(
                        DevEnvironmentGate.ENVIRONMENT,
                        "CI",
                        DevEnvironmentGate.FIXTURES_ENABLED,
                        "true")))
        .doesNotThrowAnyException();
  }
}
