package dev.fuzegate.broker.intent;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.CanonicalJson;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import javax.sql.DataSource;

/**
 * The broker's one atomic dispatch-ready commit (Phase 9, ADR-0014), through the owner-run {@code
 * fuzegate.commit_dispatch_intent}. In one transaction it re-checks the task, kill state, decision,
 * approval and grant, action, reservation, current policy and committed downstream key under the
 * reviewed lock order; claims the grant for this attempt (or accepts the same attempt's earlier
 * claim); writes the intent; binds the grant to it; moves the action RESERVED to INTENT_COMMITTED;
 * enqueues the outbox entry; and, at commit, appends the evidence of all of it. The executor can
 * dispatch only an entry this commit enqueued, and only after it is durable.
 *
 * <p>A refusal writes nothing. A failure the database reports (including an evidence append it
 * could not make) rolls the whole transaction back. Only a lost reply leaves the outcome unknown;
 * the caller then repeats the same commit, which answers {@code ALREADY_COMMITTED} when the first
 * one landed and never enqueues a second entry.
 */
public final class IntentCommitter {

  /** SQLSTATE classes after which a commit may or may not have happened. */
  private static final Set<String> AMBIGUOUS_CLASSES = Set.of("08", "57", "58", "XX");

  /** What happened to a commit. */
  public sealed interface Outcome permits Committed, Refused, Unknown {}

  /**
   * The intent and its outbox entry are durable.
   *
   * @param repeated true when an earlier, identical commit had already landed
   */
  public record Committed(boolean repeated) implements Outcome {}

  /**
   * Nothing was written.
   *
   * @param reason the database's refusal code, or COMMIT_FAILED when it rolled the commit back
   */
  public record Refused(String reason) implements Outcome {}

  /**
   * The reply was lost: repeat the same commit to learn the outcome.
   *
   * @param reason stable code
   */
  public record Unknown(String reason) implements Outcome {}

  private final DataSource dataSource;

  /**
   * @param dataSource the broker's own database role
   */
  public IntentCommitter(DataSource dataSource) {
    this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
  }

  /**
   * Commits the order's intent and enqueues the order.
   *
   * @param order the dispatch order (its intent and the trusted resolved action)
   * @param grantPayload the payload digest of the grant the intent names, if it names one
   */
  public Outcome commit(DispatchOrder order, Optional<Digest> grantPayload) {
    Objects.requireNonNull(order, "order");
    Objects.requireNonNull(grantPayload, "grantPayload");
    byte[] orderBody = CanonicalJson.bytes(order.toJson());
    byte[] intentBody = CanonicalJson.bytes(order.intent().toJson());
    Connection c;
    try {
      c = dataSource.getConnection();
    } catch (SQLException e) {
      return new Refused("STORE_UNAVAILABLE");
    }
    try {
      c.setAutoCommit(false);
      c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
      String outcome;
      try (PreparedStatement s =
          c.prepareStatement("select fuzegate.commit_dispatch_intent(?, ?, ?)")) {
        s.setBytes(1, orderBody);
        s.setBytes(2, intentBody);
        s.setString(3, grantPayload.map(Digest::value).orElse(null));
        try (ResultSet rows = s.executeQuery()) {
          rows.next();
          outcome = rows.getString(1);
        }
      } catch (SQLException | RuntimeException e) {
        // Nothing reached the commit: the transaction is rolled back (or its session is gone).
        rollbackQuietly(c);
        return new Refused("COMMIT_FAILED");
      }
      if (!"COMMITTED".equals(outcome) && !"ALREADY_COMMITTED".equals(outcome)) {
        rollbackQuietly(c);
        return new Refused(outcome == null ? "COMMIT_FAILED" : outcome);
      }
      try {
        c.commit();
      } catch (SQLException e) {
        return atCommit(e);
      }
      return new Committed("ALREADY_COMMITTED".equals(outcome));
    } catch (SQLException e) {
      rollbackQuietly(c);
      return new Refused("STORE_UNAVAILABLE");
    } finally {
      closeQuietly(c);
    }
  }

  /**
   * A failure the server reports at commit (a deferred check, such as an evidence append it could
   * not make) rolled the transaction back. A broken connection leaves the outcome unknown.
   */
  private static Outcome atCommit(SQLException e) {
    String state = e.getSQLState();
    if (state == null || state.length() < 2 || AMBIGUOUS_CLASSES.contains(state.substring(0, 2))) {
      return new Unknown("COMMIT_OUTCOME_UNKNOWN");
    }
    return new Refused("COMMIT_FAILED");
  }

  private static void rollbackQuietly(Connection c) {
    try {
      c.rollback();
    } catch (SQLException ignored) {
      // The session is gone; the server rolls the transaction back.
    }
  }

  private static void closeQuietly(Connection c) {
    try {
      c.close();
    } catch (SQLException ignored) {
      // Nothing to release that the server does not release itself.
    }
  }
}
