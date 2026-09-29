package dev.fuzegate.broker;

import dev.fuzegate.platform.FuzegatePlatformConfiguration;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Import;

/**
 * Action Broker / PEP: agent-facing API and orchestration workers (API routes arrive in Phase 3+).
 */
@SpringBootApplication
@Import(FuzegatePlatformConfiguration.class)
public class BrokerApplication {

  /** Configuration file base name, so several services can share one test JVM classpath. */
  public static final String CONFIG_NAME = "fuzegate-broker";

  public static void main(String[] args) {
    new SpringApplicationBuilder(BrokerApplication.class)
        .properties("spring.config.name=" + CONFIG_NAME)
        .run(args);
  }
}
