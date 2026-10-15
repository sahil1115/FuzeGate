package dev.fuzegate.e2e;

import dev.fuzegate.supervisor.SupervisorApplication;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * TEST-ONLY: runs the real supervisor service in its own JVM, with the {@link SyntheticActuator} as
 * its workload platform, so restart and crash claims are tested across real processes (no shared
 * memory). Arguments: a properties file of {@code key=value} lines without secrets; the database
 * password comes from {@link #PASSWORD_ENV}. Prints {@code READY <port>} once serving and stops
 * when its standard input closes.
 */
public final class SupervisorProcess {

  static final String PASSWORD_ENV = "FG_SUPERVISOR_CHILD_DB_PASSWORD";

  private SupervisorProcess() {}

  public static void main(String[] args) throws IOException {
    List<String> springArgs = new ArrayList<>();
    springArgs.add("--spring.config.name=fuzegate-supervisor");
    for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8)) {
      int eq = line.indexOf('=');
      if (eq > 0) {
        springArgs.add("--" + line);
      }
    }
    springArgs.add("--spring.datasource.password=" + System.getenv(PASSWORD_ENV));
    SpringApplication application =
        new SpringApplication(SupervisorApplication.class, SyntheticActuator.Wiring.class);
    try (ConfigurableApplicationContext context =
        application.run(springArgs.toArray(String[]::new))) {
      int port =
          Integer.parseInt(context.getEnvironment().getRequiredProperty("local.server.port"));
      System.out.println("READY " + port);
      System.out.flush();
      InputStream in = System.in;
      while (in.read() >= 0) {
        // Wait until the parent closes standard input (or dies).
      }
    }
    System.exit(0);
  }
}
