package dev.fuzegate.platform.config;

import java.io.Serial;
import java.util.List;
import java.util.stream.Collectors;

/** Thrown at startup when FuzeGate configuration is unsafe or incomplete. Fails closed. */
public final class InvalidConfigurationException extends RuntimeException {

  @Serial private static final long serialVersionUID = 1L;

  // Startup-only exception; never serialized, so the violation list is not part of its form.
  private final transient List<ConfigurationViolation> violations;

  public InvalidConfigurationException(List<ConfigurationViolation> violations) {
    super(
        "FuzeGate refused to start: invalid configuration: "
            + violations.stream()
                .map(ConfigurationViolation::toString)
                .collect(Collectors.joining("; ")));
    this.violations = List.copyOf(violations);
  }

  public List<ConfigurationViolation> violations() {
    return violations;
  }
}
