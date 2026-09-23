package dev.fuzegate.platform.config;

import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Typed FuzeGate service configuration ({@code fuzegate.*}). Cross-field and datasource rules are
 * enforced before any bean is created by {@link StartupConfigurationValidator}.
 *
 * @param environment declared deployment environment; required, no default
 * @param dispatch sensitive-dispatch settings; sensitive dispatch is off unless explicitly enabled
 *     and every security dependency is ready
 * @param dev development-only switches; refused outside DEV/CI
 */
@ConfigurationProperties("fuzegate")
@Validated
public record FuzegateProperties(
    @NotNull DeploymentEnvironment environment,
    @DefaultValue Dispatch dispatch,
    @DefaultValue Dev dev) {

  /**
   * Sensitive-dispatch switch.
   *
   * @param sensitiveEnabled request sensitive dispatch; startup fails while any security dependency
   *     is not ready
   */
  public record Dispatch(boolean sensitiveEnabled) {}

  /**
   * Development-only switches.
   *
   * @param syntheticFixturesEnabled allow development-only synthetic fixtures (e.g. pre-provisioned
   *     synthetic task records in Phase 3); forbidden in PILOT and PRODUCTION
   */
  public record Dev(boolean syntheticFixturesEnabled) {}
}
