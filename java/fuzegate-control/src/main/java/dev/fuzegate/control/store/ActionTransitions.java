package dev.fuzegate.control.store;

import java.sql.Connection;
import java.sql.SQLException;

/**
 * Action transitions the control plane may make, as APPROVAL_SERVICE only: a pending approval is
 * denied, expired (recorded as a denial) or withdrawn. The database refuses every other transition
 * for this role, and history is gap-free.
 */
public final class ActionTransitions {

  public static final String ACTOR = "APPROVAL_SERVICE";

  private ActionTransitions() {}

  /**
   * Moves an action from {@code from} to {@code to} when it is still in {@code from}.
   *
   * @return whether it moved
   */
  public static boolean move(Connection c, String actionId, String from, String to, String reason)
      throws SQLException {
    int moved =
        Sql.update(
            c,
            "update fuzegate.actions set state = ?, state_version = state_version + 1,"
                + " updated_at = now() where action_id = ? and state = ?",
            to,
            actionId,
            from);
    if (moved == 0) {
      return false;
    }
    Sql.update(
        c,
        "insert into fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,"
            + " reason_code, occurred_at) values (?, (select coalesce(max(seq), 0) + 1 from"
            + " fuzegate.action_state_history where action_id = ?), ?, ?, ?, ?, now())",
        actionId,
        actionId,
        from,
        to,
        ACTOR,
        reason);
    return true;
  }
}
