package dev.fuzegate.broker;

import dev.fuzegate.platform.FuzegatePlatformConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;

/**
 * Action Broker / PEP: agent-facing API and orchestration workers (API routes arrive in Phase 3+).
 */
@SpringBootApplication
@Import(FuzegatePlatformConfiguration.class)
public class BrokerApplication {

  public static void main(String[] args) {
    SpringApplication.run(BrokerApplication.class, args);
  }
}
