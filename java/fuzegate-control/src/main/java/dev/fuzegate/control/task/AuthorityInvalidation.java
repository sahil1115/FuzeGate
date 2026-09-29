package dev.fuzegate.control.task;

import dev.fuzegate.control.store.ActionTransitions;
import dev.fuzegate.control.store.Sql;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Map;

/**
 * Conservative MVP invalidation (TINV-11, AT-TASK-25): when a task's version or lifecycle
 * generation changes, every approval and grant bound to the task that has not been claimed for
 * dispatch becomes void, in the same transaction and after the task row is locked. Pending requests
 * are invalidated and their actions denied; approved-but-unclaimed requests are invalidated and
 * their grants revoked. Already-claimed grants (an effect may be in flight or done) and UNKNOWN
 * reservation holds are counted and left to reconciliation: invalidation never pretends to undo an
 * effect, and it never touches budgets, reservations or history.
 */
public final class AuthorityInvalidation {

  /**
   * What an invalidation did and what it left alone.
   *
   * @param invalidatedApprovals pending or unclaimed approved requests made void
   * @param revokedGrants unclaimed grants revoked
   * @param claimedAttempts grants already claimed by an execution attempt (reconciled, not undone)
   * @param unknownReservations UNKNOWN holds of the task, still held
   */
  public record Report(
      int invalidatedApprovals, int revokedGrants, int claimedAttempts, int unknownReservations) {}

  private AuthorityInvalidation() {}

  static Report invalidate(Connection c, String tenant, String task, String reason)
      throws SQLException {
    int invalidated = 0;
    for (Map<String, Object> row :
        Sql.rows(
            c,
            "update fuzegate.approval_requests r set status = 'INVALIDATED', status_reason = ?"
                + " where r.tenant_id = ? and r.task_id = ? and (r.status = 'PENDING'"
                + " or (r.status = 'APPROVED' and not exists (select 1 from"
                + " fuzegate.approval_grants g where g.approval_id = r.approval_id"
                + " and g.consumed_by_attempt_id is not null)))"
                + " returning r.action_id",
            reason,
            tenant,
            task)) {
      invalidated++;
      ActionTransitions.move(
          c, (String) row.get("action_id"), "AWAITING_APPROVAL", "DENIED", reason);
    }
    int revoked =
        Sql.update(
            c,
            "update fuzegate.approval_grants set revoked_at = now(), revocation_reason = ?"
                + " where tenant_id = ? and task_id = ? and consumed_by_attempt_id is null"
                + " and revoked_at is null",
            reason,
            tenant,
            task);
    long claimed =
        Sql.count(
            c,
            "select count(*) from fuzegate.execution_attempts where tenant_id = ? and task_id = ?",
            tenant,
            task);
    long unknown =
        Sql.count(
            c,
            "select count(*) from fuzegate.reservations where tenant_id = ? and task_id = ?"
                + " and state = 'HELD_UNKNOWN'",
            tenant,
            task);
    return new Report(invalidated, revoked, (int) claimed, (int) unknown);
  }
}
