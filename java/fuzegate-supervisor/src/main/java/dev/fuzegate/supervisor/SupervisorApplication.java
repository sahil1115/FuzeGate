package dev.fuzegate.supervisor;

import dev.fuzegate.platform.FuzegatePlatformConfiguration;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Import;

/**
 * Independent admin/kill supervisor (Phase 11, ADR-0016): its own operator identity, listener, DB
 * role, pool and threads; kill generations, leases and the deny latch; revocation; workload
 * containment actuators; quiescence and blast-radius reports.
 */
@SpringBootApplication
@Import(FuzegatePlatformConfiguration.class)
public class SupervisorApplication {

  /** Configuration file base name, so several services can share one test JVM classpath. */
  public static final String CONFIG_NAME = "fuzegate-supervisor";

  public static void main(String[] args) {
    new SpringApplicationBuilder(SupervisorApplication.class)
        .properties("spring.config.name=" + CONFIG_NAME)
        .run(args);
  }
}
