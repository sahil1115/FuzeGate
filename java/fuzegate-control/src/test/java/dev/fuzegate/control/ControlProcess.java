package dev.fuzegate.control;

import dev.fuzegate.testing.ServiceUnderTest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * TEST-ONLY: runs a real control service in its own JVM, so tests can use separate control
 * processes against one database (no shared memory, real restarts). Arguments: a properties file of
 * {@code key=value} lines without secrets; the database password comes from the environment. Prints
 * {@code READY <port>} once serving and stops when its standard input closes.
 */
public final class ControlProcess {

  static final String PASSWORD_ENV = "FG_CONTROL_CHILD_DB_PASSWORD";

  private ControlProcess() {}

  public static void main(String[] args) throws IOException {
    Map<String, String> properties = new LinkedHashMap<>();
    for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8)) {
      int eq = line.indexOf('=');
      if (eq > 0) {
        properties.put(line.substring(0, eq), line.substring(eq + 1));
      }
    }
    properties.put("spring.datasource.password", System.getenv(PASSWORD_ENV));
    try (ServiceUnderTest service = ServiceUnderTest.start(ControlApplication.class, properties)) {
      System.out.println("READY " + service.port());
      System.out.flush();
      InputStream in = System.in;
      while (in.read() >= 0) {
        // Wait until the parent closes standard input (or dies).
      }
    }
    System.exit(0);
  }
}
