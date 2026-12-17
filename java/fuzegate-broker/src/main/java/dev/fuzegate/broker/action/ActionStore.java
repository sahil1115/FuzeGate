package dev.fuzegate.broker.action;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ReleaseStatus;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.identity.grant.SignedGrant;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * The broker's own action records (Phase 10), as the broker database role: moves with their history
 * (as BROKER; the database refuses any transition that is not the broker's), the write-once binding
 * and resolved action, decisions, and the reads the transaction needs. Every write is its own
 * transaction; the broker never writes counters, grants or evidence.
 */
public final class ActionStore {

  private final DataSource dataSource;

  public ActionStore(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  /**
   * The durable state of one action.
   *
   * @param actionId action
   * @param tenant tenant
   * @param operation operation wire name
   * @param state execution state
   * @param releaseStatus response-release status
   * @param generation bound task lifecycle generation, once bound
   */
  public record ActionRow(
      ActionId actionId,
      TenantId tenant,
      String operation,
      ActionState state,
      ReleaseStatus releaseStatus,
      Optional<Long> generation) {}

  /**
   * A run as the registry holds it now.
   *
   * @param tenant tenant
   * @param workload workload
   * @param principal initiating principal
   * @param environment environment
   * @param active ACTIVE and unexpired, with an ACTIVE workload
   */
  public record RunRow(
      TenantId tenant,
      WorkloadId workload,
      PrincipalId principal,
      Environment environment,
      boolean active) {}

  /**
   * The latest approval request of an action and its grant, if one was issued.
   *
   * @param approvalId request
   * @param status request status
   * @param grant the signed grant, when issued
   * @param payloadDigest the grant's payload digest
   * @param revoked whether the grant is revoked
   * @param consumedBy the attempt that consumed it, if any
   */
  public record ApprovalRow(
      String approvalId,
      String status,
      Optional<SignedGrant> grant,
      Optional<String> payloadDigest,
      boolean revoked,
      Optional<String> consumedBy) {}

  // ------------------------------------------------------------------------------ writes

  /** Moves an action {@code from -> to} as BROKER; false when it was no longer in {@code from}. */
  public boolean move(ActionId action, ActionState from, ActionState to, String reason)
      throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try {
        boolean moved = move(c, action, from, to, reason);
        if (moved) {
          c.commit();
        } else {
          c.rollback();
        }
        return moved;
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }

  static boolean move(
      Connection c, ActionId action, ActionState from, ActionState to, String reason)
      throws SQLException {
    int moved =
        update(
            c,
            "update fuzegate.actions set state = ?, state_version = state_version + 1,"
                + " updated_at = now() where action_id = ? and state = ?",
            to.name(),
            action.value(),
            from.name());
    if (moved != 1) {
      return false;
    }
    update(
        c,
        "insert into fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,"
            + " reason_code, occurred_at) select ?, coalesce(max(seq), 0) + 1, ?, ?, 'BROKER', ?,"
            + " now() from fuzegate.action_state_history where action_id = ?",
        action.value(),
        from.name(),
        to.name(),
        reason,
        action.value());
    return true;
  }

  /**
   * Binds a PROPOSED action to its trusted resolved action and task binding (write-once), and keeps
   * the resolved action for continuation, in one transaction.
   */
  public void bind(ResolvedAction action, long generation) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try {
        int bound =
            update(
                c,
                "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = ?,"
                    + " contract_digest = ?, lifecycle_generation = ?"
                    + " where action_id = ? and state = 'PROPOSED' and action_digest is null",
                action.actionDigest().value(),
                action.task().taskId().value(),
                Math.toIntExact(action.task().contractVersion()),
                action.task().contractDigest().value(),
                generation,
                action.actionId().value());
        if (bound != 1) {
          throw new SQLException("action is not an unbound proposal", "55000");
        }
        update(
            c,
            "insert into fuzegate.resolved_actions (action_id, tenant_id, action_digest,"
                + " canonical_body) values (?, ?, ?, ?)",
            action.actionId().value(),
            action.identity().tenant().value(),
            action.actionDigest().value(),
            CanonicalJson.bytes(action.toJson()));
        c.commit();
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }

  /** Records a policy decision about an action (its evidence is appended at commit). */
  public void recordDecision(Decision decision) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      update(
          c,
          "insert into fuzegate.decisions (decision_id, action_id, tenant_id, action_digest,"
              + " task_id, contract_version, contract_digest, lifecycle_generation, outcome,"
              + " evaluated_at, canonical_body) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
          decision.id().value(),
          decision.actionId().value(),
          decision.tenant().value(),
          decision.actionDigest().value(),
          decision.task().taskId().value(),
          Math.toIntExact(decision.task().contractVersion()),
          decision.task().contractDigest().value(),
          decision.lifecycleGeneration(),
          decision.outcome().wire(),
          Timestamp.from(decision.evaluatedAt()),
          CanonicalJson.bytes(decision.toJson()));
    }
  }

  /** Releases or withholds a settled effect's response (database function; idempotent). */
  public String releaseResponse(ActionId action, String status, String reason, byte[] result)
      throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      return text(
          c,
          "select fuzegate.release_action_response(?, ?, ?, ?)",
          action.value(),
          status,
          reason,
          result);
    }
  }

  // ------------------------------------------------------------------------------ reads

  public Optional<ActionRow> action(ActionId action) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          one(
              c,
              "select action_id, tenant_id, operation, state, release_status, lifecycle_generation"
                  + " from fuzegate.actions where action_id = ?",
              action.value());
      if (row == null) {
        return Optional.empty();
      }
      Object generation = row.get("lifecycle_generation");
      return Optional.of(
          new ActionRow(
              action,
              new TenantId((String) row.get("tenant_id")),
              (String) row.get("operation"),
              ActionState.valueOf((String) row.get("state")),
              ReleaseStatus.valueOf((String) row.get("release_status")),
              generation == null
                  ? Optional.empty()
                  : Optional.of(((Number) generation).longValue())));
    }
  }

  /** The kept resolved action, only if its digest is still the action's write-once digest. */
  public Optional<ResolvedAction> resolvedAction(ActionId action) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          one(
              c,
              "select r.canonical_body, a.action_digest from fuzegate.resolved_actions r"
                  + " join fuzegate.actions a on a.action_id = r.action_id"
                  + " where r.action_id = ?",
              action.value());
      if (row == null) {
        return Optional.empty();
      }
      ResolvedAction parsed =
          Contracts.parseTrusted(
              (byte[]) row.get("canonical_body"),
              ResolvedAction.SCHEMA,
              ResolvedAction::fromFields);
      if (!parsed.actionDigest().value().equals(row.get("action_digest"))
          || !parsed.actionId().equals(action)) {
        throw new IllegalStateException("kept resolved action failed integrity checks");
      }
      return Optional.of(parsed);
    }
  }

  /** The latest approval request of an action, with its grant when one was issued. */
  public Optional<ApprovalRow> latestApproval(ActionId action) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          one(
              c,
              "select q.approval_id, q.status, g.canonical_body, g.signing_key_id, g.signature,"
                  + " g.payload_digest, g.revoked_at is not null as revoked,"
                  + " g.consumed_by_attempt_id from fuzegate.approval_requests q"
                  + " left join fuzegate.approval_grants g on g.approval_id = q.approval_id"
                  + " where q.action_id = ? order by q.created_at desc, q.approval_id desc limit 1",
              action.value());
      if (row == null) {
        return Optional.empty();
      }
      Optional<SignedGrant> grant =
          row.get("canonical_body") == null
              ? Optional.empty()
              : Optional.of(
                  new SignedGrant(
                      Contracts.parseTrusted(
                          (byte[]) row.get("canonical_body"),
                          ApprovalGrant.SCHEMA,
                          ApprovalGrant::fromFields),
                      (String) row.get("signing_key_id"),
                      (String) row.get("signature")));
      return Optional.of(
          new ApprovalRow(
              (String) row.get("approval_id"),
              (String) row.get("status"),
              grant,
              Optional.ofNullable((String) row.get("payload_digest")),
              Boolean.TRUE.equals(row.get("revoked")),
              Optional.ofNullable((String) row.get("consumed_by_attempt_id"))));
    }
  }

  /** The latest decision's outcome wire name, if any. */
  public Optional<Decision> latestDecision(ActionId action) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          one(
              c,
              "select canonical_body from fuzegate.decisions where action_id = ?"
                  + " order by evaluated_at desc, decision_id desc limit 1",
              action.value());
      return row == null
          ? Optional.empty()
          : Optional.of(
              Contracts.parseTrusted(
                  (byte[]) row.get("canonical_body"), Decision.SCHEMA, Decision::fromFields));
    }
  }

  /** The tenant's kill state: its generation, or empty when none is recorded (deny). */
  public Optional<Long> liveKillGeneration(TenantId tenant) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          one(
              c,
              "select generation, state from fuzegate.kill_switches where tenant_id = ?",
              tenant.value());
      if (row == null || !"LIVE".equals(row.get("state"))) {
        return Optional.empty();
      }
      return Optional.of(((Number) row.get("generation")).longValue());
    }
  }

  /** The run as the registry holds it now. */
  public Optional<RunRow> run(RunId run) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          one(
              c,
              "select u.tenant_id, u.workload_id, u.initiating_principal, u.environment,"
                  + " (u.status = 'ACTIVE' and u.expires_at > now() and w.status = 'ACTIVE')"
                  + " as active from fuzegate.runs u join fuzegate.workloads w"
                  + " on w.workload_id = u.workload_id and w.tenant_id = u.tenant_id"
                  + " where u.run_id = ?",
              run.value());
      if (row == null) {
        return Optional.empty();
      }
      return Optional.of(
          new RunRow(
              new TenantId((String) row.get("tenant_id")),
              new WorkloadId((String) row.get("workload_id")),
              new PrincipalId((String) row.get("initiating_principal")),
              Environment.valueOf((String) row.get("environment")),
              Boolean.TRUE.equals(row.get("active"))));
    }
  }

  /** The committed downstream key of an action (its idempotency record). */
  public String downstreamKey(ActionId action) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      return text(
          c,
          "select downstream_key from fuzegate.idempotency_records where action_id = ?",
          action.value());
    }
  }

  public Optional<String> reservationId(ActionId action) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      return Optional.ofNullable(
          text(
              c,
              "select reservation_id from fuzegate.reservations where action_id = ?",
              action.value()));
    }
  }

  /** The committed dispatch order of an action, if its intent was committed. */
  public Optional<DispatchOrder> committedOrder(ActionId action) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          one(
              c,
              "select order_body from fuzegate.dispatch_outbox where action_id = ?",
              action.value());
      return row == null
          ? Optional.empty()
          : Optional.of(DispatchOrder.parse((byte[]) row.get("order_body")));
    }
  }

  /** Refunds in one of {@code states}, oldest first. */
  public List<ActionId> inStates(List<ActionState> states, int limit) throws SQLException {
    return inStates(dev.fuzegate.contracts.model.Operation.REFUND_CREATE, states, limit);
  }

  /** Actions of one operation in one of {@code states}, oldest first. */
  public List<ActionId> inStates(
      dev.fuzegate.contracts.model.Operation operation, List<ActionState> states, int limit)
      throws SQLException {
    return inStates(operation, states, limit, 0);
  }

  /**
   * Actions of one operation in one of {@code states}, oldest first, skipping the first {@code
   * offset} (plan PHASE 4: repeated scans rotate through every waiting row).
   */
  public List<ActionId> inStates(
      dev.fuzegate.contracts.model.Operation operation,
      List<ActionState> states,
      int limit,
      int offset)
      throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      List<ActionId> out = new ArrayList<>();
      for (Map<String, Object> row :
          all(
              c,
              "select action_id from fuzegate.actions where operation = ?"
                  + " and state = any (?) order by updated_at, action_id limit ? offset ?",
              operation.wire(),
              c.createArrayOf("text", states.stream().map(Enum::name).toArray()),
              limit,
              offset)) {
        out.add(new ActionId((String) row.get("action_id")));
      }
      return out;
    }
  }

  // ------------------------------------------------------------------------------ helpers

  static int update(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      return s.executeUpdate();
    }
  }

  static String text(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      try (ResultSet rows = s.executeQuery()) {
        return rows.next() ? rows.getString(1) : null;
      }
    }
  }

  static Map<String, Object> one(Connection c, String sql, Object... args) throws SQLException {
    List<Map<String, Object>> rows = all(c, sql, args);
    return rows.isEmpty() ? null : rows.get(0);
  }

  static List<Map<String, Object>> all(Connection c, String sql, Object... args)
      throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      try (ResultSet rows = s.executeQuery()) {
        List<Map<String, Object>> out = new ArrayList<>();
        int n = rows.getMetaData().getColumnCount();
        while (rows.next()) {
          Map<String, Object> row = new LinkedHashMap<>();
          for (int i = 1; i <= n; i++) {
            row.put(rows.getMetaData().getColumnLabel(i), rows.getObject(i));
          }
          out.add(row);
        }
        return out;
      }
    }
  }

  private static void bind(PreparedStatement s, Object... args) throws SQLException {
    for (int i = 0; i < args.length; i++) {
      s.setObject(i + 1, args[i]);
    }
  }
}
