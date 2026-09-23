package dev.fuzegate.supervisor;

import dev.fuzegate.platform.FuzegatePlatformConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;

/**
 * Independent admin/kill supervisor with its own identity, port and DB role (kill path arrives in
 * Phase 11).
 */
@SpringBootApplication
@Import(FuzegatePlatformConfiguration.class)
public class SupervisorApplication {

  public static void main(String[] args) {
    SpringApplication.run(SupervisorApplication.class, args);
  }
}
