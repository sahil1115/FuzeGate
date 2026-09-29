package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ExecutorId;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * The executor's action moves, through the owner-run functions (V10, with the V11 outbox claim):
 * the dispatch fence and the outcome record. The executor role has no table write privilege, so
 * these are the only way it can move an action. Each call is its own transaction, and the fence
 * returns only after its commit (with its evidence) was acknowledged.
 */
final class DispatchFence {

  private final DataSource dataSource;

  DispatchFence(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  /**
   * Re-checks the mutable prerequisites and this worker's outbox claim under lock and moves the
   * action INTENT_COMMITTED to DISPATCHING. Empty when fenced; otherwise the refusal the database
   * reported. An exception means the fence's outcome is not known, and nothing may be sent.
   */
  Optional<DispatchResult.Refused> fence(
      String intentId, ExecutorId self, ExecutionEnvelope envelope, DispatchOutbox.Claim claim)
      throws SQLException {
    String outcome =
        call(
            "select fuzegate.fence_executor_dispatch(?, ?, ?, ?, ?, ?, ?, ?)",
            intentId,
            self.value(),
            envelope.digest().value(),
            envelope.state().killGeneration(),
            envelope.state().policy().revision(),
            envelope.state().policy().bundleDigest().value(),
            claim.owner(),
            claim.token());
    if ("FENCED".equals(outcome)) {
      return Optional.empty();
    }
    DispatchRefusal refusal;
    try {
      refusal = DispatchRefusal.valueOf(outcome);
    } catch (IllegalArgumentException | NullPointerException e) {
      refusal = DispatchRefusal.STORE_UNAVAILABLE;
    }
    return Optional.of(DispatchResult.Refused.of(refusal, "FENCE"));
  }

  /**
   * The last check immediately before a fenced request is sent (Phase 11): the tenant is still LIVE
   * at the bound kill generation with a current supervisor lease, and the run is still ACTIVE.
   * {@code CLEAR} or the reason not to send; an exception also means not to send.
   */
  String presend(String intentId, long killGeneration) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s = c.prepareStatement("select fuzegate.presend_check(?, ?)")) {
      s.setString(1, intentId);
      s.setLong(2, killGeneration);
      try (ResultSet rows = s.executeQuery()) {
        return rows.next() && rows.getString(1) != null ? rows.getString(1) : "UNANSWERED";
      }
    }
  }

  /** Records the outcome of a fenced dispatch; true when recorded now. */
  boolean record(ExecutorId self, OutcomeReceipt receipt) throws SQLException {
    String outcome =
        call(
            "select fuzegate.record_executor_outcome(?, ?, ?, ?, ?, ?)",
            receipt.intent().value(),
            self.value(),
            receipt.outcome().wire(),
            receipt.source().wire(),
            receipt.id().value(),
            CanonicalJson.bytes(receipt.toJson()));
    return "RECORDED".equals(outcome);
  }

  /**
   * Records the provider job of a dispatch the provider accepted asynchronously (Phase 10): its id,
   * cancellability and deadline; the owner is the executor that fenced it. True when recorded now
   * or already recorded for the same job.
   */
  boolean recordJob(String intentId, String jobId, boolean cancellable, Instant deadline)
      throws SQLException {
    String outcome =
        call(
            "select fuzegate.record_provider_job(?, ?, ?, ?)",
            intentId,
            jobId,
            cancellable,
            OffsetDateTime.ofInstant(deadline, ZoneOffset.UTC));
    return "RECORDED".equals(outcome) || "ALREADY_RECORDED".equals(outcome);
  }

  private String call(String sql, Object... args) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try (PreparedStatement s = c.prepareStatement(sql)) {
        for (int i = 0; i < args.length; i++) {
          s.setObject(i + 1, args[i]);
        }
        String outcome;
        try (ResultSet rows = s.executeQuery()) {
          rows.next();
          outcome = rows.getString(1);
        }
        c.commit();
        return outcome;
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }
}
