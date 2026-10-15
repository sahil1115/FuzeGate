package dev.fuzegate.testing;

import dev.fuzegate.contracts.SampleContracts;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

/**
 * TEST-ONLY trusted fixtures (LUW-P2): one complete refund reservation, in the shape V8 requires of
 * an effect (reservation, side-effect ledger entry naming its destination, recipient lines),
 * written in the CALLER's transaction by the owning role. Nothing here is a production path; it
 * only builds rows the database rules are checked against.
 */
final class RefundFixtures {

  static final String DIGEST = SampleContracts.ZERO_DIGEST.value();

  /** What {@link #shape} created. */
  record Shape(String task, String action, String reservation, String claim) {}

  private RefundFixtures() {}

  static void exec(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      s.execute();
    }
  }

  static String text(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (ResultSet rows = s.executeQuery()) {
        return rows.next() ? rows.getString(1) : null;
      }
    }
  }

  static long count(Connection c, String sql, Object... args) throws SQLException {
    return Long.parseLong(text(c, sql, args));
  }

  /**
   * A task, a bound action walked to RESERVED, its HELD reservation, and (when {@code complete})
   * the side-effect ledger entry for {@code destination} and the recipient lines; when {@code
   * claim} is set, the claim function is called last, as the broker's reserve does. The caller
   * commits or rolls back.
   */
  static Shape shape(
      Connection c,
      String tenant,
      String destination,
      String order,
      String payment,
      boolean complete,
      boolean claim)
      throws SQLException {
    String suffix = UUID.randomUUID().toString().substring(0, 12);
    String task = "task-p2-" + suffix;
    String action = "act-p2-" + suffix;
    String reservation = "rsv-p2-" + suffix;
    exec(
        c,
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 1, ?, ?, 'x', 'SANDBOX', '\\x7b7d'::bytea)",
        task,
        tenant,
        DIGEST);
    exec(
        c,
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        task,
        tenant,
        task);
    exec(
        c,
        "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
            + " idempotency_key, request_digest, state) values (?, ?, 'refund.create', 'req-1', ?,"
            + " ?, 'PROPOSED')",
        action,
        tenant,
        "idem-" + suffix,
        DIGEST);
    exec(
        c,
        "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = 1,"
            + " contract_digest = ?, lifecycle_generation = 1 where action_id = ?",
        DIGEST,
        task,
        DIGEST,
        action);
    for (String state : new String[] {"VALIDATED", "READY", "RESERVED"}) {
      exec(
          c,
          "update fuzegate.actions set state = ?, state_version = state_version + 1"
              + " where action_id = ?",
          state,
          action);
    }
    for (String dimension : new String[] {"TASK", "ROOT_LINEAGE"}) {
      exec(
          c,
          "insert into fuzegate.budget_policies (tenant_id, dimension, unit, currency, period,"
              + " limit_amount) values (?, ?, 'RECIPIENTS', '-', 'CUMULATIVE', 10)"
              + " on conflict do nothing",
          tenant,
          dimension);
      exec(
          c,
          "insert into fuzegate.budget_accounts (account_id, tenant_id, dimension, dim_key, unit,"
              + " currency, period, limit_amount) values (?, ?, ?, ?, 'RECIPIENTS', '-', 'ALL', 10)",
          tenant + "|" + dimension + "|" + task + "|RECIPIENTS|-|ALL",
          tenant,
          dimension,
          task);
    }
    exec(
        c,
        "insert into fuzegate.reservations (reservation_id, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, root_task_id, state, expires_at,"
            + " canonical_body, run_id, principal_id, workload_id, lifecycle_generation,"
            + " max_attempts, task_deadline) values (?, ?, ?, ?, 1, ?, ?, 'HELD',"
            + " now() + interval '1 hour', '\\x7b7d'::bytea, 'run-1', 'user-1', 'wl-a', 1, 6,"
            + " now() + interval '1 hour')",
        reservation,
        action,
        tenant,
        task,
        DIGEST,
        task);
    if (complete) {
      exec(
          c,
          "insert into fuzegate.side_effect_ledger (action_id, reservation_id, tenant_id,"
              + " root_task_id, task_id, contract_version, run_id, principal_id, workload_id,"
              + " operation, effect_class, capabilities, destination_id, recipient_digest,"
              + " records, irreversible, status) values (?, ?, ?, ?, ?, 1, 'run-1', 'user-1',"
              + " 'wl-a', 'refund.create', 'MONEY_MOVEMENT', ARRAY['SPEND_MONEY'], ?, ?, 1, true,"
              + " 'RESERVED')",
          action,
          reservation,
          tenant,
          task,
          task,
          destination,
          DIGEST);
    }
    String claimed = null;
    if (claim) {
      claimed =
          text(
              c,
              "select fuzegate.claim_refund_targets(?, ?, ?, ?, ?, ?)",
              reservation,
              action,
              tenant,
              destination,
              order,
              payment);
    }
    if (complete) {
      for (String dimension : new String[] {"TASK", "ROOT_LINEAGE"}) {
        exec(
            c,
            "insert into fuzegate.reservation_lines (reservation_id, account_id, dimension, unit,"
                + " semantics, amount, effective_limit) values (?, ?, ?, 'RECIPIENTS',"
                + " 'CONSUMABLE', 1, 10)",
            reservation,
            tenant + "|" + dimension + "|" + task + "|RECIPIENTS|-|ALL",
            dimension);
      }
    }
    return new Shape(task, action, reservation, claimed);
  }

  /**
   * The action walked to UNKNOWN and its hold to HELD_UNKNOWN (an uncertain, post-intent effect).
   */
  static void makeUnknown(Connection c, Shape shape) throws SQLException {
    for (String state : new String[] {"INTENT_COMMITTED", "DISPATCHING", "UNKNOWN"}) {
      exec(
          c,
          "update fuzegate.actions set state = ?, state_version = state_version + 1"
              + " where action_id = ?",
          state,
          shape.action());
    }
    exec(
        c,
        "update fuzegate.reservations set state = 'HELD_UNKNOWN' where reservation_id = ?",
        shape.reservation());
  }

  /** The action cancelled before any intent and its hold released (no effect happened). */
  static void release(Connection c, Shape shape) throws SQLException {
    exec(
        c,
        "update fuzegate.actions set state = 'CANCELLED', state_version = state_version + 1"
            + " where action_id = ?",
        shape.action());
    exec(
        c,
        "update fuzegate.reservations set state = 'RELEASED' where reservation_id = ?",
        shape.reservation());
  }
}
