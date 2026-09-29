package dev.fuzegate.supervisor.recovery;

import dev.fuzegate.verifier.TrustRoot;
import dev.fuzegate.verifier.WitnessState;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * The operator's restore-recovery tool (Phase 17 runbook {@code docs/runbooks/backup-restore.md}).
 * It connects as the supervisor role only (never the migration or an application role), reads the
 * witness state and the customer's export from files the operator fetched, and calls {@link
 * RestoreFence}. It cannot resume a task, decide an approval or send anything.
 *
 * <pre>
 *   status
 *   check    &lt;witness-state.json&gt; &lt;trust-root.json&gt; &lt;trust-root-sha256&gt;
 *   declare  &lt;witness-state.json&gt; &lt;trust-root.json&gt; &lt;trust-root-sha256&gt; &lt;reason&gt; &lt;absence-seconds&gt;
 *   continue &lt;epoch&gt; &lt;export-dir&gt; &lt;witness-state.json&gt; &lt;trust-root.json&gt; &lt;trust-root-sha256&gt;
 *   reset    &lt;epoch&gt;
 *   unexplained &lt;tenant&gt; &lt;downstream-key&gt; &lt;provider-reference&gt; &lt;amount-minor&gt; &lt;currency&gt;
 *   lift     &lt;epoch&gt;
 * </pre>
 *
 * Environment: {@code FUZEGATE_RECOVERY_JDBC_URL}, {@code FUZEGATE_RECOVERY_OPERATOR} (the recorded
 * actor id) and {@code FUZEGATE_RECOVERY_PASSWORD_FILE} (the supervisor role's password file).
 */
public final class RestoreFenceCli {

  private RestoreFenceCli() {}

  public static void main(String[] args) throws IOException, SQLException {
    PrintStream out = System.out;
    String url = System.getenv("FUZEGATE_RECOVERY_JDBC_URL");
    String operator = System.getenv("FUZEGATE_RECOVERY_OPERATOR");
    String passwordFile = System.getenv("FUZEGATE_RECOVERY_PASSWORD_FILE");
    if (args.length == 0 || url == null || operator == null || passwordFile == null) {
      System.err.println(
          "usage: status | check | declare | continue | reset | unexplained | lift (see Javadoc);"
              + " FUZEGATE_RECOVERY_JDBC_URL, FUZEGATE_RECOVERY_OPERATOR and"
              + " FUZEGATE_RECOVERY_PASSWORD_FILE must be set");
      System.exit(2);
      return;
    }
    DriverManagerDataSource db =
        new DriverManagerDataSource(
            url, "fuzegate_supervisor", Files.readString(Path.of(passwordFile)).strip());
    RestoreFence fence = new RestoreFence(db, Clock.systemUTC());
    switch (args[0]) {
      case "status" -> out.println(fence.status());
      case "check" -> out.println(fence.position(heads(args[1], args[2], args[3])));
      case "declare" ->
          out.println(
              fence.declare(
                  operator,
                  args[4],
                  heads(args[1], args[2], args[3]),
                  Duration.ofSeconds(Long.parseLong(args[5]))));
      case "continue" ->
          out.println(
              fence.continueJournal(
                  Long.parseLong(args[1]),
                  Path.of(args[2]),
                  trust(args[4], args[5]),
                  Files.readAllBytes(Path.of(args[3])),
                  operator));
      case "reset" -> out.println(fence.resetAuthority(Long.parseLong(args[1]), operator));
      case "unexplained" ->
          out.println(
              fence.reportUnexplained(args[1], args[2], args[3], Long.parseLong(args[4]), args[5]));
      case "lift" -> out.println(fence.lift(Long.parseLong(args[1]), operator));
      default -> {
        System.err.println("unknown command " + args[0]);
        System.exit(2);
      }
    }
  }

  private static TrustRoot trust(String file, String sha256) throws IOException {
    return TrustRoot.load(Files.readAllBytes(Path.of(file)), sha256);
  }

  private static List<WitnessState.Head> heads(String state, String trustFile, String sha256)
      throws IOException {
    return RestoreFence.witnessedHeads(
        Files.readAllBytes(Path.of(state)), trust(trustFile, sha256));
  }
}
