package dev.fuzegate.e2e;

import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.executor.credential.DevelopmentFileCredentialProvider;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.executor.kill.JdbcKillLiveness;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.identity.grant.GrantVerifier;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * TEST-ONLY child process for Checkpoint C2 crash injection. It runs one production step against
 * the scenario database through a {@link FaultingDataSource} that parks at a commit boundary,
 * prints {@code AT <point>} and waits; the parent then kills the process (SIGKILL /
 * TerminateProcess), a real crash at that point. The database sees the connection drop: an open
 * transaction rolls back, a committed one stays.
 *
 * <p>Arguments: {@code step point jdbcUrl role ...}. Steps and their extra arguments:
 *
 * <ul>
 *   <li>{@code grant-claim grantId payloadDigest executorId attemptId}: the broker's claim-first
 *       grant claim ({@code fuzegate.claim_approval_grant}) in its own transaction;
 *   <li>{@code intent-commit orderFile payloadDigest|-}: the broker's atomic dispatch-ready commit;
 *   <li>{@code outbox-claim|provider-submit executorId baseUrl credentialFile keyId publicKey}: a
 *       production executor worker draining the outbox ({@code dispatchDue}).
 * </ul>
 *
 * Points: {@code BEFORE} (the transaction is complete but not committed) or {@code AFTER}
 * (committed, reply not yet returned). For {@code provider-submit}, BEFORE is right after the fence
 * committed (nothing sent yet) and AFTER is while the provider's answer is being recorded (the
 * provider has made the refund; the outcome is not yet durable). The role's password comes from
 * {@code FG_C2_DB_PASSWORD} and is never printed; the credential file is read by the credential
 * provider only.
 */
public final class DispatchCrashChild {

  private DispatchCrashChild() {}

  public static void main(String[] args) throws Exception {
    String step = args[0];
    String point = args[1];
    PrintStream out = System.out;
    FaultingDataSource data =
        new FaultingDataSource(
            "c2-crash-child",
            new DriverManagerDataSource(args[2], args[3], System.getenv("FG_C2_DB_PASSWORD")));
    boolean before = point.equals("BEFORE");
    FaultingDataSource.Rule rule =
        switch (step) {
          case "grant-claim" -> park(data, FaultingDataSource.COMMIT, before);
          case "intent-commit" ->
              park(data, FaultingDataSource.commitOf("commit_dispatch_intent"), before);
          case "outbox-claim" ->
              park(data, FaultingDataSource.commitOf("claim_dispatch_outbox"), before);
          case "provider-submit" ->
              before
                  ? data.schedule(
                      FaultingDataSource.commitOf("fence_executor_dispatch"),
                      FaultingDataSource.Action.PAUSE_AFTER,
                      1,
                      1,
                      null)
                  : data.schedule(
                      FaultingDataSource.commitOf("record_executor_outcome"),
                      FaultingDataSource.Action.PAUSE,
                      1,
                      1,
                      null);
          default -> throw new IllegalArgumentException("unknown step " + step);
        };
    Thread watcher =
        new Thread(
            () -> {
              try {
                if (rule.awaitReached(90)) {
                  out.println("AT " + step + " " + point);
                  out.flush();
                }
              } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
              }
            });
    watcher.setDaemon(true);
    watcher.start();
    String result =
        switch (step) {
          case "grant-claim" -> claim(data, args[4], args[5], args[6], args[7]);
          case "intent-commit" -> {
            DispatchOrder order = DispatchOrder.parse(Files.readAllBytes(Path.of(args[4])));
            Optional<Digest> payload =
                args[5].equals("-") ? Optional.empty() : Optional.of(new Digest(args[5]));
            yield String.valueOf(new IntentCommitter(data).commit(order, payload));
          }
          default -> {
            try (RefundDispatcher worker = dispatcher(data, args)) {
              List<DispatchResult> results = worker.dispatchDue(10);
              yield String.valueOf(results.size());
            }
          }
        };
    // Only reached if the parent never kills us (the parent's assertions then fail).
    out.println("DONE " + result.length());
    out.flush();
  }

  private static FaultingDataSource.Rule park(
      FaultingDataSource data, String commitPoint, boolean before) {
    return data.schedule(
        commitPoint,
        before ? FaultingDataSource.Action.PAUSE : FaultingDataSource.Action.PAUSE_AFTER,
        1,
        1,
        null);
  }

  private static String claim(
      FaultingDataSource data, String grant, String payload, String executor, String attempt)
      throws Exception {
    try (Connection c = data.getConnection()) {
      c.setAutoCommit(false);
      String outcome;
      try (PreparedStatement s =
          c.prepareStatement("select outcome from fuzegate.claim_approval_grant(?, ?, ?, ?)")) {
        s.setString(1, grant);
        s.setString(2, payload);
        s.setString(3, executor);
        s.setString(4, attempt);
        try (ResultSet rows = s.executeQuery()) {
          rows.next();
          outcome = rows.getString(1);
        }
      }
      c.commit();
      return outcome;
    }
  }

  private static RefundDispatcher dispatcher(FaultingDataSource data, String[] args) {
    ExecutorId self = new ExecutorId(args[4]);
    Clock clock = Clock.systemUTC();
    return new RefundDispatcher(
        self,
        data,
        new JdbcKillLiveness(data),
        new GrantVerifier(
            new GrantKeys.Trust(Map.of(args[7], GrantSigning.decodePublic(args[8]))),
            Duration.ofSeconds(5)),
        new DevelopmentFileCredentialProvider(
            Path.of(args[6]), Set.of(DispatchHarness.PAYMENTS), clock, Duration.ZERO),
        ApprovedDestination.fromBaseUrl(
            DispatchHarness.PAYMENTS,
            args[5],
            List.of(Cidr.parse(Pipeline.PROVIDER_RANGE)),
            List.of()),
        Environment.SANDBOX,
        HostResolver.SYSTEM,
        () -> true,
        clock);
  }
}
