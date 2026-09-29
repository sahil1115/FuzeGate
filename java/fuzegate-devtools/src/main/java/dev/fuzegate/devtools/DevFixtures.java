package dev.fuzegate.devtools;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.BindingId;
import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.EventId;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskBinding;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLifecycleEvent;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.TaskTerms.Provenance;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.budget.BudgetPolicy;
import dev.fuzegate.domain.budget.PilotBudget;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * DEVELOPMENT-ONLY pre-provisioned synthetic task records for Phase 3 read-only tests, until Phase
 * 7's activation service exists. Every record is labelled as a development fixture (actor {@code
 * dev-fixture-provisioner}, template {@code tmpl-dev-fixture}). Callers must pass {@link
 * DevEnvironmentGate} first; this class is never on a service classpath.
 *
 * <p>Synthetic world: tenant-acme has customers A and B, each with its own support task, workload
 * and run; tenant-globex has customer G. Every synthetic principal and workload holds only the
 * support.read operation grant. Extra runs exist for negative tests: a PRODUCTION run of workload A
 * (no binding), an ENDED run, and a run of a REVOKED workload.
 */
public final class DevFixtures {

  public static final TenantId ACME = new TenantId("tenant-acme");
  public static final TenantId GLOBEX = new TenantId("tenant-globex");

  public static final String PROVISIONER = "dev-fixture-provisioner";

  /**
   * A synthetic workload run.
   *
   * @param run run id
   * @param tenant tenant
   * @param workload workload
   * @param principal initiating user
   * @param environment environment
   * @param status ACTIVE, ENDED or REVOKED
   */
  public record SyntheticRun(
      String run,
      TenantId tenant,
      String workload,
      String principal,
      Environment environment,
      String status) {}

  /**
   * A synthetic support task bound to one run.
   *
   * @param task task id
   * @param run bound run
   * @param customer customer in scope
   * @param tickets tickets in scope
   * @param orders orders in scope
   */
  public record SyntheticTask(
      String task, SyntheticRun run, String customer, List<String> tickets, List<String> orders) {}

  public static final SyntheticRun RUN_A =
      new SyntheticRun(
          "run-a-0001",
          ACME,
          "wl-support-a",
          "user-support-lead-01",
          Environment.SANDBOX,
          "ACTIVE");
  public static final SyntheticRun RUN_B =
      new SyntheticRun(
          "run-b-0001",
          ACME,
          "wl-support-b",
          "user-support-agent-02",
          Environment.SANDBOX,
          "ACTIVE");
  public static final SyntheticRun RUN_G =
      new SyntheticRun(
          "run-g-0001", GLOBEX, "wl-globex", "user-globex-01", Environment.SANDBOX, "ACTIVE");
  public static final SyntheticRun RUN_A_PRODUCTION =
      new SyntheticRun(
          "run-a-prod-0001",
          ACME,
          "wl-support-a",
          "user-support-lead-01",
          Environment.PRODUCTION,
          "ACTIVE");
  public static final SyntheticRun RUN_A_ENDED =
      new SyntheticRun(
          "run-a-ended-0001",
          ACME,
          "wl-support-a",
          "user-support-lead-01",
          Environment.SANDBOX,
          "ENDED");
  public static final SyntheticRun RUN_REVOKED_WORKLOAD =
      new SyntheticRun(
          "run-r-0001", ACME, "wl-revoked", "user-support-lead-01", Environment.SANDBOX, "ACTIVE");

  public static final SyntheticTask TASK_A =
      new SyntheticTask(
          "task-a-support",
          RUN_A,
          "cust-A",
          List.of("ticket-A-7", "ticket-A-8"),
          List.of("order-A-1"));
  public static final SyntheticTask TASK_B =
      new SyntheticTask(
          "task-b-support", RUN_B, "cust-B", List.of("ticket-B-3"), List.of("order-B-1"));
  public static final SyntheticTask TASK_G =
      new SyntheticTask(
          "task-g-support", RUN_G, "cust-G", List.of("ticket-G-2"), List.of("order-G-1"));

  static final List<SyntheticRun> RUNS =
      List.of(RUN_A, RUN_B, RUN_G, RUN_A_PRODUCTION, RUN_A_ENDED, RUN_REVOKED_WORKLOAD);
  static final List<SyntheticTask> TASKS = List.of(TASK_A, TASK_B, TASK_G);
  static final Map<String, TenantId> WORKLOADS =
      Map.of(
          "wl-support-a", ACME,
          "wl-support-b", ACME,
          "wl-globex", GLOBEX,
          "wl-revoked", ACME);

  private static final TaskActor ACTOR = TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, PROVISIONER);

  /** The development operator issuer (Phase 11). */
  public static final String OPERATOR_ISSUER = "https://operator-issuer.fuzegate.local";

  private DevFixtures() {}

  /**
   * Inserts the synthetic registry and task records in one transaction, skipping ones that exist.
   * The connection must belong to the migration role (the only role that may write these tables).
   */
  public static void provision(Connection connection, Instant now) throws SQLException {
    Instant t0 = now.truncatedTo(ChronoUnit.MILLIS);
    boolean autoCommit = connection.getAutoCommit();
    connection.setAutoCommit(false);
    try {
      for (Map.Entry<String, TenantId> workload : WORKLOADS.entrySet()) {
        boolean revoked = workload.getKey().equals("wl-revoked");
        exec(
            connection,
            "insert into fuzegate.workloads (workload_id, tenant_id, status, revoked_at)"
                + " values (?, ?, ?, ?) on conflict (workload_id) do nothing",
            workload.getKey(),
            workload.getValue().value(),
            revoked ? "REVOKED" : "ACTIVE",
            revoked ? Timestamp.from(t0) : null);
      }
      for (SyntheticRun run : RUNS) {
        exec(
            connection,
            "insert into fuzegate.runs (run_id, tenant_id, workload_id, initiating_principal,"
                + " environment, status, started_at, expires_at, ended_at)"
                + " values (?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict (run_id) do nothing",
            run.run(),
            run.tenant().value(),
            run.workload(),
            run.principal(),
            run.environment().name(),
            run.status(),
            Timestamp.from(t0.minus(Duration.ofHours(1))),
            Timestamp.from(t0.plus(Duration.ofDays(7))),
            run.status().equals("ACTIVE") ? null : Timestamp.from(t0));
      }
      // Principal and workload operation authority (TINV-02): reads only, as in Phase 3.
      for (SyntheticRun run : RUNS) {
        exec(
            connection,
            "insert into fuzegate.principals (tenant_id, principal_id, status)"
                + " values (?, ?, 'ACTIVE') on conflict do nothing",
            run.tenant().value(),
            run.principal());
        exec(
            connection,
            "insert into fuzegate.principal_operation_grants (tenant_id, principal_id, operation)"
                + " values (?, ?, 'support.read') on conflict do nothing",
            run.tenant().value(),
            run.principal());
      }
      for (Map.Entry<String, TenantId> workload : WORKLOADS.entrySet()) {
        exec(
            connection,
            "insert into fuzegate.workload_operation_grants (tenant_id, workload_id, operation)"
                + " values (?, ?, 'support.read') on conflict do nothing",
            workload.getValue().value(),
            workload.getKey());
      }
      // The pilot's conservative budget (ADR-0011) for every synthetic tenant: without a policy
      // for a dimension, reservations are denied.
      for (TenantId tenant : List.of(ACME, GLOBEX)) {
        for (BudgetPolicy p : PilotBudget.policies("USD")) {
          exec(
              connection,
              "insert into fuzegate.budget_policies (tenant_id, dimension, unit, currency, period,"
                  + " limit_amount) values (?, ?, ?, ?, ?, ?) on conflict do nothing",
              tenant.value(),
              p.dimension().wire(),
              p.unit().wire(),
              p.currencyColumn(),
              p.period().name(),
              p.limit());
        }
        exec(
            connection,
            "insert into fuzegate.budget_settings (tenant_id, reservation_ttl_seconds,"
                + " max_consecutive_no_progress) values (?, ?, ?) on conflict do nothing",
            tenant.value(),
            PilotBudget.RESERVATION_TTL.toSeconds(),
            PilotBudget.MAX_CONSECUTIVE_NO_PROGRESS);
      }
      for (SyntheticTask task : TASKS) {
        if (!exists(connection, task.task())) {
          provisionTask(connection, task, t0);
        }
      }
      // Phase 11: development operators of the independent kill path (the operator issuer is a
      // local development key; enterprise MFA is H-6). One may kill, another may recover.
      for (TenantId tenant : List.of(ACME, GLOBEX)) {
        exec(
            connection,
            "insert into fuzegate.operators (issuer, subject, tenant_id, operator_id, may_kill,"
                + " may_recover, status) values (?, 'oncall-alice', ?, 'op-dev-alice', true, false,"
                + " 'ACTIVE'), (?, 'lead-bob', ?, 'op-dev-bob', false, true, 'ACTIVE')"
                + " on conflict do nothing",
            OPERATOR_ISSUER,
            tenant.value(),
            OPERATOR_ISSUER,
            tenant.value());
        // The tenant's kill switch starts LIVE at generation 0; the supervisor leases it.
        exec(
            connection,
            "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
                + " values (?, 0, 'LIVE', 'PROVISIONED') on conflict do nothing",
            tenant.value());
      }
      connection.commit();
    } catch (SQLException | RuntimeException e) {
      connection.rollback();
      throw e;
    } finally {
      connection.setAutoCommit(autoCommit);
    }
  }

  /** The task contract a synthetic task is provisioned with. */
  public static TaskContract contract(SyntheticTask task, Instant t0) {
    TaskId id = new TaskId(task.task());
    List<ResourceScope> resources =
        new java.util.ArrayList<>(
            List.of(ResourceScope.exact(ResourceKind.CUSTOMER, task.customer())));
    task.tickets().forEach(t -> resources.add(ResourceScope.exact(ResourceKind.TICKET, t)));
    task.orders().forEach(o -> resources.add(ResourceScope.exact(ResourceKind.ORDER, o)));
    return new TaskContract(
        id,
        1,
        task.run().tenant(),
        new PrincipalId(task.run().principal()),
        List.of(
            new WorkloadBinding(
                new WorkloadId(task.run().workload()), Optional.of(new RunId(task.run().run())))),
        new TaskLineage(Optional.empty(), id),
        task.run().environment(),
        "DEVELOPMENT FIXTURE: read support data for customer "
            + task.customer()
            + " (read-only Phase 3 tests).",
        List.of(Operation.SUPPORT_READ),
        List.of(Operation.MODEL_GENERATE),
        resources,
        new DestinationRules(
            List.of(DestinationClass.SUPPORT_SYSTEM),
            List.of(
                new DestinationRules.DataClassRule(
                    DataClass.CUSTOMER_PII, List.of(DestinationClass.SUPPORT_SYSTEM)),
                new DestinationRules.DataClassRule(
                    DataClass.SUPPORT_CONTENT, List.of(DestinationClass.SUPPORT_SYSTEM)))),
        new TaskCeilings(Optional.empty(), Optional.empty(), 0, 50, 0, 0, 0, 86_400),
        List.of(),
        new ValidityWindow(t0.minus(Duration.ofHours(1)), t0.plus(Duration.ofDays(7))),
        List.of(
            new CompletionCondition(CompletionConditionType.HUMAN_CONFIRMATION, Optional.empty())),
        new Provenance(
            new TemplateId("tmpl-dev-fixture"),
            1,
            new Digest("sha256:" + "0".repeat(64)),
            ACTOR,
            CreationChannel.TRUSTED_WORKFLOW,
            t0));
  }

  private static void provisionTask(Connection c, SyntheticTask task, Instant t0)
      throws SQLException {
    TaskContract contract = contract(task, t0);
    TenantId tenant = task.run().tenant();
    TaskId id = contract.taskId();
    exec(
        c,
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 1, ?, ?, ?, ?, ?)",
        id.value(),
        tenant.value(),
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        contract.environment().name(),
        CanonicalJson.bytes(contract.toJson()));
    exec(
        c,
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        tenant.value(),
        id.value());
    event(
        c,
        new TaskLifecycleEvent(
            new EventId("evt-" + id.value() + "-1"),
            tenant,
            id,
            1,
            Optional.empty(),
            TaskLifecycleState.DRAFT,
            0,
            1,
            ACTOR,
            "DEV_FIXTURE_CREATED",
            Optional.empty(),
            t0));
    event(
        c,
        new TaskLifecycleEvent(
            new EventId("evt-" + id.value() + "-2"),
            tenant,
            id,
            1,
            Optional.of(TaskLifecycleState.DRAFT),
            TaskLifecycleState.ACTIVE,
            1,
            2,
            ACTOR,
            "DEV_FIXTURE_ACTIVATED",
            Optional.empty(),
            t0));
    exec(
        c,
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    TaskBinding binding =
        new TaskBinding(
            new BindingId("bind-" + id.value()),
            tenant,
            id,
            new WorkloadId(task.run().workload()),
            new RunId(task.run().run()),
            new PrincipalId(task.run().principal()),
            task.run().environment(),
            ACTOR,
            t0,
            Optional.empty());
    exec(
        c,
        "insert into fuzegate.task_bindings (binding_id, tenant_id, task_id, workload_id, run_id,"
            + " initiating_principal, environment, bound_by_type, bound_by_id, bound_at,"
            + " expires_at, canonical_body) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        binding.id().value(),
        tenant.value(),
        id.value(),
        binding.workload().value(),
        binding.run().value(),
        binding.initiatingPrincipal().value(),
        binding.environment().name(),
        ACTOR.type().name(),
        PROVISIONER,
        Timestamp.from(t0),
        null,
        CanonicalJson.bytes(binding.toJson()));
  }

  private static void event(Connection c, TaskLifecycleEvent e) throws SQLException {
    exec(
        c,
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        e.id().value(),
        e.tenant().value(),
        e.task().value(),
        (int) e.contractVersion(),
        e.fromState().map(Enum::name).orElse(null),
        e.toState().name(),
        e.fromGeneration(),
        e.toGeneration(),
        e.actor().type().name(),
        PROVISIONER,
        e.reasonCode(),
        Timestamp.from(e.occurredAt()),
        CanonicalJson.bytes(e.toJson()));
  }

  private static boolean exists(Connection c, String taskId) throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement("select 1 from fuzegate.tasks where task_id = ?")) {
      s.setString(1, taskId);
      try (ResultSet rows = s.executeQuery()) {
        return rows.next();
      }
    }
  }

  private static void exec(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      s.executeUpdate();
    }
  }
}
