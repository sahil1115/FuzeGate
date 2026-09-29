package dev.fuzegate.e2e;

import dev.fuzegate.adapters.payments.RefundAdapter;
import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.ExternalRef;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * TEST-ONLY child process for Checkpoint B2 crash injection: reserves one action through the
 * production {@link JdbcBudgetLedger}, and parks at a fault point ({@code BEFORE_COMMIT}: the
 * reservation's transaction is complete but not committed; {@code AFTER_COMMIT}: committed, reply
 * not yet returned). It prints {@code AT <point>} and waits; the parent then kills the process
 * (SIGKILL / TerminateProcess), which is a real process crash at that point.
 *
 * <p>Arguments: jdbc url, role, point, file holding the action's canonical JSON, recipient. The
 * role's password comes from the environment variable {@code FG_B2_DB_PASSWORD} and is never
 * printed.
 */
public final class CrashChild {

  private CrashChild() {}

  public static void main(String[] args) throws IOException, InterruptedException {
    String url = args[0];
    String role = args[1];
    String point = args[2];
    ResolvedAction action =
        Contracts.parseTrusted(
            Files.readAllBytes(Path.of(args[3])),
            ResolvedAction.SCHEMA,
            ResolvedAction::fromFields);
    ExternalRef recipient = new ExternalRef(args[4]);
    PrintStream out = System.out;
    FaultingDataSource data =
        new FaultingDataSource(
            "crash-child",
            new DriverManagerDataSource(url, role, System.getenv("FG_B2_DB_PASSWORD")));
    FaultingDataSource.Rule rule =
        data.schedule(
            FaultingDataSource.COMMIT,
            point.equals("BEFORE_COMMIT")
                ? FaultingDataSource.Action.PAUSE
                : FaultingDataSource.Action.PAUSE_AFTER,
            1,
            1,
            null);
    Thread watcher =
        new Thread(
            () -> {
              try {
                if (rule.awaitReached(60)) {
                  out.println("AT " + point);
                  out.flush();
                }
              } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
              }
            });
    watcher.setDaemon(true);
    watcher.start();
    JdbcBudgetLedger.ReserveOutcome outcome =
        new JdbcBudgetLedger(data)
            .reserve(
                new JdbcBudgetLedger.ReservationRequest(
                    action, RefundAdapter.SUPPORT, RefundAdapter.COST, Optional.of(recipient)));
    // Only reached if the parent never kills us (the test then fails on its own assertions).
    out.println("DONE " + outcome.getClass().getSimpleName());
    out.flush();
  }
}
