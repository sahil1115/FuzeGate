package dev.fuzegate.broker.intent;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import javax.sql.DataSource;

/**
 * Conservative crash recovery of dispatch outbox entries (Phase 9, ADR-0014), under the broker's
 * service authority, never the agent's. It works from durable records only, through the owner-run
 * {@code fuzegate.recover_dispatch}:
 *
 * <ul>
 *   <li>an entry whose claim lapsed before any fence was never sent (the executor sends only after
 *       the fence commits): it is requeued with the next fencing token while it can still be
 *       dispatched, or its action is cancelled and its reservation released once it cannot;
 *   <li>a fenced dispatch with no recorded outcome may have reached the provider: its action
 *       becomes UNKNOWN and its reservation stays held for reconciliation (Phase 10). It is never
 *       resent and never reported as a success or a failure;
 *   <li>a live lease is left alone.
 * </ul>
 *
 * Every step is idempotent: repeating it after a lost reply finds nothing more to do.
 */
public final class DispatchRecovery {

  /** What recovery did with one entry. */
  public enum Outcome {
    /** Never fenced and still dispatchable: claimable again, with the next fencing token. */
    REQUEUED,
    /** Never fenced and no longer dispatchable: action cancelled, reservation released. */
    ABANDONED,
    /** Fenced without a recorded outcome: action UNKNOWN, reservation held. */
    MARKED_UNKNOWN,
    /** The action had already moved on; the entry is closed. */
    CLOSED,
    /** A worker's lease is still live. */
    LEASE_HELD,
    /** Unclaimed and still dispatchable. */
    STILL_PENDING,
    /** Already finished or abandoned. */
    NOTHING_TO_DO,
    /** No outbox entry exists for the intent. */
    NO_ENTRY
  }

  private final DataSource dataSource;

  /**
   * @param dataSource the broker's own database role
   */
  public DispatchRecovery(DataSource dataSource) {
    this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
  }

  /** Recovers one entry. */
  public Outcome recover(String intentId) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
      try (PreparedStatement s = c.prepareStatement("select fuzegate.recover_dispatch(?)")) {
        s.setString(1, intentId);
        String outcome;
        try (ResultSet rows = s.executeQuery()) {
          rows.next();
          outcome = rows.getString(1);
        }
        c.commit();
        return Outcome.valueOf(outcome);
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }

  /**
   * Recovers up to {@code limit} lapsed or undispatchable entries, oldest first, each in its own
   * short transaction (so recovery never holds many rows locked against the fence).
   */
  public Map<String, Outcome> sweep(int limit) throws SQLException {
    Map<String, Outcome> outcomes = new LinkedHashMap<>();
    for (int i = 0; i < limit; i++) {
      Map<String, Outcome> one = sweepOne();
      if (one.isEmpty()) {
        break;
      }
      outcomes.putAll(one);
    }
    return outcomes;
  }

  private Map<String, Outcome> sweepOne() throws SQLException {
    Map<String, Outcome> outcomes = new LinkedHashMap<>();
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
      try (PreparedStatement s =
          c.prepareStatement("select intent_id, outcome from fuzegate.recover_dispatches(1)")) {
        try (ResultSet rows = s.executeQuery()) {
          while (rows.next()) {
            outcomes.put(rows.getString(1), Outcome.valueOf(rows.getString(2)));
          }
        }
        c.commit();
        return outcomes;
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }
}
