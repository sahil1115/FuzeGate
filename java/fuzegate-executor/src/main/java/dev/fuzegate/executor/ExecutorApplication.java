package dev.fuzegate.executor;

import dev.fuzegate.platform.FuzegatePlatformConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;

/**
 * Credential-owning trusted executor process (adapters and credential custody arrive in Phase 8).
 */
@SpringBootApplication
@Import(FuzegatePlatformConfiguration.class)
public class ExecutorApplication {

  public static void main(String[] args) {
    SpringApplication.run(ExecutorApplication.class, args);
  }
}
