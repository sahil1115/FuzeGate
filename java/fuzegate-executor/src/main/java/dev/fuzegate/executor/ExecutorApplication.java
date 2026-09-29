package dev.fuzegate.executor;

import dev.fuzegate.platform.FuzegatePlatformConfiguration;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Import;

/**
 * Credential-owning trusted executor process: registered adapters, credential custody, and the
 * fenced, envelope-checked dispatch path (Phase 8). Sensitive dispatch stays behind the platform
 * dispatch guard.
 */
@SpringBootApplication
@Import(FuzegatePlatformConfiguration.class)
public class ExecutorApplication {

  /** Configuration file base name, so several services can share one test JVM classpath. */
  public static final String CONFIG_NAME = "fuzegate-executor";

  public static void main(String[] args) {
    new SpringApplicationBuilder(ExecutorApplication.class)
        .properties("spring.config.name=" + CONFIG_NAME)
        .run(args);
  }
}
