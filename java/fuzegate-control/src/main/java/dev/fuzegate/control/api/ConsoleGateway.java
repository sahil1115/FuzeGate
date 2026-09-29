package dev.fuzegate.control.api;

import dev.fuzegate.control.console.ConsoleReads;
import dev.fuzegate.control.console.ConsoleSessions;
import java.util.Optional;

/**
 * The configured console gateway, or nothing (every console request refused).
 *
 * @param enabled the gateway, when a console origin is configured
 */
public record ConsoleGateway(Optional<Enabled> enabled) {

  /**
   * The wired gateway.
   *
   * @param origin the one allowed browser origin
   * @param sessions server-side sessions
   * @param reads tenant-scoped read views
   */
  public record Enabled(String origin, ConsoleSessions sessions, ConsoleReads reads) {}
}
