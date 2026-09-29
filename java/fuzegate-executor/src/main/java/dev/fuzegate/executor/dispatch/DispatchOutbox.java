package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.model.ExecutorId;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;

/**
 * The executor's side of the dispatch outbox (Phase 9, ADR-0014), through the V11 owner-run
 * functions: claim an entry with a lease and the next fencing token, or give an unfenced claim
 * back. The fence admits a dispatch only for the current owner and token with a live lease, so a
 * worker whose claim lapsed and was taken over can never dispatch.
 */
final class DispatchOutbox {

  /**
   * A held claim.
   *
   * @param intentId the claimed entry's intent
   * @param owner this worker's claim owner id
   * @param token the fencing token this claim took
   */
  record Claim(String intentId, String owner, long token) {}

  /**
   * A claimed entry with its stored order.
   *
   * @param claim the claim
   * @param order the order's canonical bytes, as UTF-8 text
   */
  record Pending(Claim claim, String order) {}

  /** The result of claiming one named entry. */
  sealed interface EntryClaim permits Claimed, NotClaimed {}

  /**
   * @param claim the claim taken
   */
  record Claimed(Claim claim) implements EntryClaim {}

  /**
   * @param refusal why the entry cannot be claimed now
   */
  record NotClaimed(DispatchRefusal refusal) implements EntryClaim {}

  private final DataSource dataSource;

  DispatchOutbox(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  /** Claims the entry of one intent (the internal dispatch route). */
  EntryClaim claim(String intentId, ExecutorId self, String owner, Duration lease)
      throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try (PreparedStatement s =
          c.prepareStatement(
              "select outcome, claim_token from fuzegate.claim_dispatch_entry(?, ?, ?, ?)")) {
        s.setString(1, intentId);
        s.setString(2, self.value());
        s.setString(3, owner);
        s.setInt(4, Math.toIntExact(lease.toSeconds()));
        String outcome;
        long token;
        try (ResultSet rows = s.executeQuery()) {
          rows.next();
          outcome = rows.getString(1);
          token = rows.getLong(2);
        }
        c.commit();
        return switch (outcome) {
          case "CLAIMED" -> new Claimed(new Claim(intentId, owner, token));
          case "NO_ENTRY" -> new NotClaimed(DispatchRefusal.PREREQUISITE_MISSING);
          case "WRONG_EXECUTOR" -> new NotClaimed(DispatchRefusal.WRONG_EXECUTOR);
          case "FINISHED", "NOT_DISPATCHABLE" -> new NotClaimed(DispatchRefusal.ALREADY_DISPATCHED);
          case "CLAIM_HELD" -> new NotClaimed(DispatchRefusal.CLAIM_HELD);
          case "CLAIM_LIMIT" -> new NotClaimed(DispatchRefusal.CLAIM_LIMIT);
          default -> new NotClaimed(DispatchRefusal.STORE_UNAVAILABLE);
        };
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }

  /** Claims up to {@code limit} due entries for this executor (the outbox worker). */
  List<Pending> claimDue(ExecutorId self, String owner, Duration lease, int limit)
      throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try (PreparedStatement s =
          c.prepareStatement(
              "select intent_id, claim_token, order_body"
                  + " from fuzegate.claim_dispatch_outbox(?, ?, ?, ?)")) {
        s.setString(1, self.value());
        s.setString(2, owner);
        s.setInt(3, Math.toIntExact(lease.toSeconds()));
        s.setInt(4, limit);
        List<Pending> claimed = new ArrayList<>();
        try (ResultSet rows = s.executeQuery()) {
          while (rows.next()) {
            claimed.add(
                new Pending(
                    new Claim(rows.getString(1), owner, rows.getLong(2)),
                    new String(rows.getBytes(3), StandardCharsets.UTF_8)));
          }
        }
        c.commit();
        return claimed;
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }

  /** Gives an unfenced claim back; false when this worker no longer holds it. */
  boolean release(Claim claim, String reason) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try (PreparedStatement s =
          c.prepareStatement("select fuzegate.release_dispatch_claim(?, ?, ?, ?)")) {
        s.setString(1, claim.intentId());
        s.setString(2, claim.owner());
        s.setLong(3, claim.token());
        s.setString(4, reason);
        String outcome;
        try (ResultSet rows = s.executeQuery()) {
          rows.next();
          outcome = rows.getString(1);
        }
        c.commit();
        return "RELEASED".equals(outcome);
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }
}
