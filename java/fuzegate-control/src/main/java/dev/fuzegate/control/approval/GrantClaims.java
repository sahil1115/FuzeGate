package dev.fuzegate.control.approval;

import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.identity.grant.SignedGrant;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

/**
 * Single-use grant consumption bound to one durable execution attempt (INV-06, AT-APPR-03). The
 * consumer (the broker's dispatch transaction, Phase 9/10, or the executor, Phase 8) first verifies
 * the signed grant against the current envelope ({@link
 * dev.fuzegate.identity.grant.GrantVerifier}), then calls {@code fuzegate.claim_approval_grant}
 * inside its own transaction. The claim locks the task, then the grant; it refuses a consumed,
 * revoked, expired, stale-task or wrong-executor grant, and binds it to the attempt. The attempt id
 * is derived from the action, so a consumer that crashed after committing the claim and retries
 * reuses its attempt ({@link Outcome#REUSED}) instead of authorizing a new effect.
 */
public final class GrantClaims {

  /** Claim outcomes, as the database function reports them. */
  public enum Outcome {
    CLAIMED,
    REUSED,
    GRANT_UNKNOWN,
    GRANT_MISMATCH,
    WRONG_EXECUTOR,
    GRANT_CONSUMED,
    GRANT_REVOKED,
    GRANT_EXPIRED,
    APPROVAL_NOT_APPROVED,
    TASK_STALE,
    ACTION_STATE;

    /** Whether the caller holds the grant for its attempt. */
    public boolean authorizes() {
      return this == CLAIMED || this == REUSED;
    }
  }

  /**
   * A claim result.
   *
   * @param outcome outcome
   * @param attemptId the attempt holding the grant, when {@link Outcome#authorizes()}
   */
  public record Claim(Outcome outcome, Optional<String> attemptId) {}

  private GrantClaims() {}

  /** The first execution attempt's id for an action (stable across crashes and retries). */
  public static String firstAttemptId(ActionId action) {
    return "att-1-" + action.value();
  }

  /**
   * Claims {@code grant} for {@code attemptId} on the caller's connection and transaction; the
   * caller commits together with its other dispatch records.
   */
  public static Claim claim(Connection c, SignedGrant grant, ExecutorId executor, String attemptId)
      throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select outcome, claimed_attempt_id from fuzegate.claim_approval_grant(?, ?, ?, ?)")) {
      s.setString(1, grant.grant().id().value());
      s.setString(2, grant.grant().payloadDigest().value());
      s.setString(3, executor.value());
      s.setString(4, attemptId);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          throw new SQLException("claim returned no row");
        }
        return new Claim(
            Outcome.valueOf(r.getString("outcome")),
            Optional.ofNullable(r.getString("claimed_attempt_id")));
      }
    }
  }
}
