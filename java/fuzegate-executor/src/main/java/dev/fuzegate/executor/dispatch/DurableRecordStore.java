package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DurableState.ActionRow;
import dev.fuzegate.executor.dispatch.DurableState.AttemptRow;
import dev.fuzegate.executor.dispatch.DurableState.Binding;
import dev.fuzegate.executor.dispatch.DurableState.ContractRow;
import dev.fuzegate.executor.dispatch.DurableState.GrantRow;
import dev.fuzegate.executor.dispatch.DurableState.IdempotencyRow;
import dev.fuzegate.executor.dispatch.DurableState.IntentRow;
import dev.fuzegate.executor.dispatch.DurableState.ReservationRow;
import dev.fuzegate.executor.dispatch.DurableState.RunRow;
import dev.fuzegate.executor.dispatch.DurableState.TaskRow;
import dev.fuzegate.identity.grant.SignedGrant;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * Loads the {@link DurableState} of an order with the executor's read-only database role, in one
 * read-only repeatable-read transaction. It only selects: nothing is written here, and nothing is
 * locked (the executor role has no row-lock privilege; the fence locks, as the owner).
 */
final class DurableRecordStore {

  private final DataSource dataSource;

  DurableRecordStore(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  /** Reads the snapshot; throws {@link SQLException} when the store cannot be read. */
  DurableState load(DispatchOrder order) throws SQLException {
    ExecutionEnvelope envelope = order.intent().envelope();
    ResolvedAction action = order.action();
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      c.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
      c.setReadOnly(true);
      try {
        Optional<ContractRow> contract =
            contract(c, envelope.task().taskId().value(), envelope.task().contractVersion());
        String run = action.identity().run().value();
        String workload = action.identity().workload().value();
        String tenant = envelope.tenant().value();
        DurableState state =
            new DurableState(
                now(c),
                intent(c, order.intent().id().value()),
                action(c, envelope.actionId().value()),
                task(c, envelope.task().taskId().value()),
                contract,
                idempotency(c, envelope.actionId().value()),
                reservation(c, envelope.reservation().value()),
                run(c, run),
                exists(
                    c,
                    "select 1 from fuzegate.workloads where workload_id = ? and tenant_id = ?"
                        + " and status = 'ACTIVE'",
                    workload,
                    tenant),
                contract.isPresent()
                    && exists(
                        c,
                        "select 1 from fuzegate.task_bindings where task_id = ? and tenant_id = ?"
                            + " and workload_id = ? and run_id = ? and initiating_principal = ?"
                            + " and environment = ? and revoked_at is null"
                            + " and (expires_at is null or expires_at > now())",
                        envelope.task().taskId().value(),
                        tenant,
                        workload,
                        run,
                        action.identity().initiatingPrincipal().value(),
                        contract.get().environment().name()),
                decision(c, envelope.actionId().value()),
                contract.isPresent()
                    ? activePolicy(c, tenant, contract.get().environment())
                    : Optional.empty(),
                envelope.grant().isPresent()
                    ? grant(c, envelope.grant().get().value())
                    : Optional.empty(),
                attempt(c, order.intent().id().value()),
                exists(
                    c,
                    "select 1 from fuzegate.executor_dispatches where action_id = ?",
                    envelope.actionId().value()));
        c.commit();
        return state;
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }

  private static java.time.Instant now(Connection c) throws SQLException {
    try (PreparedStatement s = c.prepareStatement("select now()");
        ResultSet rows = s.executeQuery()) {
      rows.next();
      return rows.getTimestamp(1).toInstant();
    }
  }

  private static Optional<IntentRow> intent(Connection c, String intentId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select intent_id, action_id, attempt_number, tenant_id, task_id, contract_version,"
                + " contract_digest, lifecycle_generation, envelope_digest, reservation_id,"
                + " grant_id, provider_idempotency_key, canonical_body"
                + " from fuzegate.execution_intents where intent_id = ?")) {
      s.setString(1, intentId);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          return Optional.empty();
        }
        return Optional.of(
            new IntentRow(
                r.getString("intent_id"),
                r.getString("action_id"),
                r.getLong("attempt_number"),
                r.getString("tenant_id"),
                binding(r),
                r.getString("envelope_digest"),
                r.getString("reservation_id"),
                Optional.ofNullable(r.getString("grant_id")),
                r.getString("provider_idempotency_key"),
                new String(r.getBytes("canonical_body"), StandardCharsets.UTF_8)));
      }
    }
  }

  private static Optional<ActionRow> action(Connection c, String actionId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select tenant_id, operation, action_digest, task_id, contract_version,"
                + " contract_digest, lifecycle_generation, state, request_digest, idempotency_key"
                + " from fuzegate.actions where action_id = ?")) {
      s.setString(1, actionId);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          return Optional.empty();
        }
        Optional<Binding> binding =
            r.getString("task_id") == null ? Optional.empty() : Optional.of(binding(r));
        return Optional.of(
            new ActionRow(
                r.getString("tenant_id"),
                r.getString("operation"),
                Optional.ofNullable(r.getString("action_digest")),
                binding,
                r.getString("state"),
                r.getString("request_digest"),
                r.getString("idempotency_key")));
      }
    }
  }

  private static Optional<TaskRow> task(Connection c, String taskId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select tenant_id, lifecycle_state, current_contract_version, lifecycle_generation"
                + " from fuzegate.tasks where task_id = ?")) {
      s.setString(1, taskId);
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(
                new TaskRow(
                    r.getString("tenant_id"),
                    r.getString("lifecycle_state"),
                    r.getLong("current_contract_version"),
                    r.getLong("lifecycle_generation")))
            : Optional.empty();
      }
    }
  }

  private static Optional<ContractRow> contract(Connection c, String taskId, long version)
      throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select contract_digest, environment, canonical_body"
                + " from fuzegate.task_contract_versions where task_id = ? and contract_version = ?")) {
      s.setString(1, taskId);
      s.setLong(2, version);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          return Optional.empty();
        }
        Optional<TaskContract> contract;
        try {
          contract =
              Optional.of(
                  Contracts.parseTrusted(
                      r.getBytes("canonical_body"), TaskContract.SCHEMA, TaskContract::fromFields));
        } catch (RuntimeException e) {
          contract = Optional.empty();
        }
        return Optional.of(
            new ContractRow(
                r.getString("contract_digest"),
                Environment.valueOf(r.getString("environment")),
                contract));
      }
    }
  }

  private static Optional<IdempotencyRow> idempotency(Connection c, String actionId)
      throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select tenant_id, principal_id, workload_id, operation, idempotency_key,"
                + " request_digest, downstream_key, resend_deadline > now() as resend_open"
                + " from fuzegate.idempotency_records where action_id = ?")) {
      s.setString(1, actionId);
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(
                new IdempotencyRow(
                    r.getString("tenant_id"),
                    r.getString("principal_id"),
                    r.getString("workload_id"),
                    r.getString("operation"),
                    r.getString("idempotency_key"),
                    r.getString("request_digest"),
                    r.getString("downstream_key"),
                    r.getBoolean("resend_open")))
            : Optional.empty();
      }
    }
  }

  private static Optional<ReservationRow> reservation(Connection c, String reservationId)
      throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select action_id, tenant_id, task_id, contract_version, contract_digest,"
                + " lifecycle_generation, state, expires_at > now() as unexpired, run_id,"
                + " principal_id, workload_id from fuzegate.reservations where reservation_id = ?")) {
      s.setString(1, reservationId);
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(
                new ReservationRow(
                    r.getString("action_id"),
                    r.getString("tenant_id"),
                    binding(r),
                    r.getString("state"),
                    r.getBoolean("unexpired"),
                    r.getString("run_id"),
                    r.getString("principal_id"),
                    r.getString("workload_id")))
            : Optional.empty();
      }
    }
  }

  private static Optional<RunRow> run(Connection c, String runId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select tenant_id, workload_id, initiating_principal, environment, status,"
                + " expires_at > now() as unexpired from fuzegate.runs where run_id = ?")) {
      s.setString(1, runId);
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(
                new RunRow(
                    r.getString("tenant_id"),
                    r.getString("workload_id"),
                    r.getString("initiating_principal"),
                    Environment.valueOf(r.getString("environment")),
                    r.getString("status"),
                    r.getBoolean("unexpired")))
            : Optional.empty();
      }
    }
  }

  private static Optional<Decision> decision(Connection c, String actionId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select canonical_body from fuzegate.decisions where action_id = ?"
                + " order by evaluated_at desc, decision_id desc limit 1")) {
      s.setString(1, actionId);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          return Optional.empty();
        }
        try {
          return Optional.of(
              Contracts.parseTrusted(
                  r.getBytes("canonical_body"), Decision.SCHEMA, Decision::fromFields));
        } catch (RuntimeException e) {
          return Optional.empty();
        }
      }
    }
  }

  private static Optional<PolicyRef> activePolicy(
      Connection c, String tenant, Environment environment) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select revision, bundle_digest from fuzegate.policy_activations"
                + " where tenant_id = ? and environment = ? order by revision desc limit 1")) {
      s.setString(1, tenant);
      s.setString(2, environment.name());
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(
                new PolicyRef(new Digest(r.getString("bundle_digest")), r.getLong("revision")))
            : Optional.empty();
      }
    }
  }

  private static Optional<GrantRow> grant(Connection c, String grantId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select g.tenant_id, g.action_id, g.task_id, g.contract_version, g.contract_digest,"
                + " g.lifecycle_generation, g.envelope_digest, g.executor_id,"
                + " g.consumed_by_attempt_id, g.revoked_at is not null as revoked,"
                + " g.canonical_body, g.signing_key_id, g.signature, q.status"
                + " from fuzegate.approval_grants g left join fuzegate.approval_requests q"
                + " on q.approval_id = g.approval_id where g.grant_id = ?")) {
      s.setString(1, grantId);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          return Optional.empty();
        }
        SignedGrant signed;
        try {
          signed =
              new SignedGrant(
                  Contracts.parseTrusted(
                      r.getBytes("canonical_body"),
                      ApprovalGrant.SCHEMA,
                      ApprovalGrant::fromFields),
                  r.getString("signing_key_id"),
                  r.getString("signature"));
        } catch (RuntimeException e) {
          return Optional.empty();
        }
        return Optional.of(
            new GrantRow(
                signed,
                r.getString("tenant_id"),
                r.getString("action_id"),
                binding(r),
                r.getString("envelope_digest"),
                r.getString("executor_id"),
                Optional.ofNullable(r.getString("consumed_by_attempt_id")),
                r.getBoolean("revoked"),
                Optional.ofNullable(r.getString("status"))));
      }
    }
  }

  private static Optional<AttemptRow> attempt(Connection c, String attemptId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select attempt_id, grant_id, executor_id, action_id, attempt_number, task_id,"
                + " contract_version, contract_digest, lifecycle_generation, envelope_digest"
                + " from fuzegate.execution_attempts where attempt_id = ?")) {
      s.setString(1, attemptId);
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(
                new AttemptRow(
                    r.getString("attempt_id"),
                    r.getString("grant_id"),
                    r.getString("executor_id"),
                    r.getString("action_id"),
                    r.getLong("attempt_number"),
                    binding(r),
                    r.getString("envelope_digest")))
            : Optional.empty();
      }
    }
  }

  private static Binding binding(ResultSet r) throws SQLException {
    return new Binding(
        r.getString("task_id"),
        r.getLong("contract_version"),
        r.getString("contract_digest"),
        r.getLong("lifecycle_generation"));
  }

  private static boolean exists(Connection c, String sql, String... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setString(i + 1, args[i]);
      }
      try (ResultSet r = s.executeQuery()) {
        return r.next();
      }
    }
  }
}
