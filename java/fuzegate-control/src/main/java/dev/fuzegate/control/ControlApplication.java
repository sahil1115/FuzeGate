package dev.fuzegate.control;

import dev.fuzegate.platform.FuzegatePlatformConfiguration;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Import;

/**
 * Trusted control plane: exact-action approvals, signed grants and task administration, with its
 * own identity, port and database role (ADR-0002, ADR-0012). It never dispatches an effect.
 */
@SpringBootApplication
@Import(FuzegatePlatformConfiguration.class)
public class ControlApplication {

  /** Configuration file base name, so several services can share one test JVM classpath. */
  public static final String CONFIG_NAME = "fuzegate-control";

  public static void main(String[] args) {
    new SpringApplicationBuilder(ControlApplication.class)
        .properties("spring.config.name=" + CONFIG_NAME)
        .run(args);
  }
}
