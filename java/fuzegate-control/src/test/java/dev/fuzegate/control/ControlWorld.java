package dev.fuzegate.control;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.GrantIssuer;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.human.MfaAssurance;
import dev.fuzegate.control.human.VerifiedHuman;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.TaskAdministration;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.security.KeyPair;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.sql.DataSource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * TEST-ONLY Phase 7 fixture: a fresh, fully migrated database, synthetic registry records written
 * by the owning role (the administrator's stand-in), and control services that connect as the
 * control plane's own runtime role. The owning role also stands in for the broker (Phase 10) when
 * it moves an action to AWAITING_APPROVAL or READY.
 */
public final class ControlWorld {

  public static final String ISSUER = "https://idp.test";
  public static final String TENANT = "tenant-acme";
  public static final String OTHER_TENANT = "tenant-beta";
  public static final String INITIATOR = "user-support-lead-01";
  public static final String ALICE = "user-alice";
  public static final String BOB = "user-bob";
  public static final String CAROL = "user-carol";
  public static final String DAVE = "user-dave";
  public static final String EXECUTOR = "executor-refunds-01";

  public final PostgresFixture db = PostgresFixture.shared();
  public final String database;
  public final KeyPair grantKeys = GrantSigning.generate();
  public final GrantKeys.Trust trust;

  public ControlWorld(String name) {
    this.database = db.migratedDatabase("fuzegate_p7_" + name);
    this.trust = new GrantKeys.Trust(Map.of("grant-test-k1", grantKeys.getPublic()));
    try {
      seed();
    } catch (SQLException e) {
      throw new IllegalStateException("fixture", e);
    }
  }

  private void seed() throws SQLException {
    for (String tenant : List.of(TENANT, OTHER_TENANT)) {
      principal(tenant, INITIATOR, "refund.create", "support.read");
    }
    principal(TENANT, ALICE, "refund.create", "support.read");
    principal(TENANT, BOB, "refund.create", "support.read");
    principal(TENANT, CAROL, "refund.create", "support.read");
    principal(OTHER_TENANT, DAVE, "refund.create", "support.read");
    human(TENANT, INITIATOR, "sub-support-lead-01");
    human(TENANT, ALICE, "sub-alice");
    human(TENANT, BOB, "sub-bob");
    human(TENANT, CAROL, "sub-carol");
    human(OTHER_TENANT, DAVE, "sub-dave");
    for (String who : List.of(INITIATOR, ALICE, BOB)) {
      role(TENANT, who, "ACTION_APPROVER", "refund.create");
    }
    role(OTHER_TENANT, DAVE, "ACTION_APPROVER", "refund.create");
    role(TENANT, ALICE, "TASK_ACTIVATOR", "-");
    role(TENANT, BOB, "TASK_ACTIVATOR", "-");
    role(TENANT, ALICE, "TASK_CHANGE_REVIEWER", "-");
    role(TENANT, BOB, "TASK_CHANGE_REVIEWER", "-");
    owner(
        "insert into fuzegate.workloads (workload_id, tenant_id, status)"
            + " values ('wl-support-agent', ?, 'ACTIVE')",
        TENANT);
    for (String op : List.of("refund.create", "support.read")) {
      owner(
          "insert into fuzegate.workload_operation_grants (tenant_id, workload_id, operation)"
              + " values (?, 'wl-support-agent', ?)",
          TENANT,
          op);
    }
  }

  // ------------------------------------------------------------------------------------------
  // Registry
  // ------------------------------------------------------------------------------------------

  public void principal(String tenant, String principal, String... operations) throws SQLException {
    owner(
        "insert into fuzegate.principals (tenant_id, principal_id, status) values (?, ?, 'ACTIVE')"
            + " on conflict do nothing",
        tenant,
        principal);
    for (String op : operations) {
      owner(
          "insert into fuzegate.principal_operation_grants (tenant_id, principal_id, operation)"
              + " values (?, ?, ?) on conflict do nothing",
          tenant,
          principal,
          op);
    }
  }

  public void human(String tenant, String principal, String subject) throws SQLException {
    owner(
        "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
            + " values (?, ?, ?, ?, 'ACTIVE')",
        ISSUER,
        subject,
        tenant,
        principal);
  }

  public void role(String tenant, String principal, String role, String operation)
      throws SQLException {
    owner(
        "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " values (?, ?, ?, ?)",
        tenant,
        principal,
        role,
        operation);
  }

  public void template(TaskTemplate template) throws SQLException {
    owner(
        "insert into fuzegate.task_templates (tenant_id, template_id, template_version,"
            + " template_digest, status, canonical_body, reviewed_by)"
            + " values (?, ?, ?, ?, 'REVIEWED', ?, 'user-template-reviewer')",
        template.tenant().value(),
        template.id().value(),
        template.version(),
        template.digest().value(),
        CanonicalJson.bytes(template.toJson()));
  }

  public void workflow(String tenant, String workflowId, TaskTemplate template)
      throws SQLException {
    owner(
        "insert into fuzegate.trusted_workflows (tenant_id, workflow_id, template_id,"
            + " template_version, status) values (?, ?, ?, ?, 'ACTIVE')",
        tenant,
        workflowId,
        template.id().value(),
        template.version());
  }

  // ------------------------------------------------------------------------------------------
  // Tasks and actions (owner role stands in for trusted provisioning and the broker)
  // ------------------------------------------------------------------------------------------

  /** Inserts a version and a task at DRAFT generation 1. */
  public void draftTask(TaskContract contract) throws SQLException {
    version(contract);
    owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, ?, 'DRAFT', 1)",
        contract.taskId().value(),
        contract.tenant().value(),
        contract.taskId().value(),
        contract.contractVersion());
  }

  /** Inserts a task ACTIVE at generation 2 (trusted provisioning). */
  public void activeTask(TaskContract contract) throws SQLException {
    draftTask(contract);
    owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        contract.taskId().value());
  }

  public void version(TaskContract contract) throws SQLException {
    owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, ?, ?, ?, ?, ?, ?)",
        contract.taskId().value(),
        contract.contractVersion(),
        contract.tenant().value(),
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        contract.environment().name(),
        CanonicalJson.bytes(contract.toJson()));
  }

  /** The broker's stand-in: a resolved, bound action awaiting approval. */
  public void awaitingApproval(ApprovalFixture.Refund refund) throws SQLException {
    var action = refund.action();
    owner(
        "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
            + " idempotency_key, request_digest, state) values (?, ?, 'refund.create', ?, ?, ?,"
            + " 'PROPOSED')",
        action.actionId().value(),
        action.identity().tenant().value(),
        action.requestId().value(),
        action.idempotencyKey().value(),
        action.requestDigest().value());
    owner(
        "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = ?,"
            + " contract_digest = ?, lifecycle_generation = ?, state = 'VALIDATED',"
            + " state_version = 2 where action_id = ?",
        action.actionDigest().value(),
        action.task().taskId().value(),
        action.task().contractVersion(),
        action.task().contractDigest().value(),
        refund.envelope().state().taskLifecycleGeneration(),
        action.actionId().value());
    moveAction(action.actionId().value(), "AWAITING_APPROVAL");
  }

  /** Moves an action one transition as the owner (a broker stand-in). */
  public void moveAction(String actionId, String to) throws SQLException {
    owner(
        "update fuzegate.actions set state = ?, state_version = state_version + 1"
            + " where action_id = ?",
        to,
        actionId);
  }

  public String actionState(String actionId) throws SQLException {
    return (String) single("select state from fuzegate.actions where action_id = ?", actionId);
  }

  /** A fresh ACTIVE refund task of the fixture template (unique id). */
  public TaskContract newActiveTask() throws SQLException {
    TaskContract task =
        TaskFixture.contract(
            TaskFixture.template(new TenantId(TENANT)),
            new TaskId("task-" + UUID.randomUUID()),
            1,
            new TenantId(TENANT),
            List.of("order-A-1", "order-A-2"),
            TaskFixture.ceilings(20_000, 10_000, 5),
            Instant.now().minusSeconds(60).truncatedTo(ChronoUnit.MILLIS),
            86_400,
            TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, "user-author-01"));
    activeTask(task);
    return task;
  }

  /** A fixture refund with a fresh action id, bound to {@code task} at {@code generation}. */
  public static ApprovalFixture fixture(TaskContract task, long generation) {
    ApprovalFixture fixture = new ApprovalFixture();
    fixture.task = task;
    fixture.generation = generation;
    fixture.actionId = "act-" + UUID.randomUUID();
    fixture.executor = new ExecutorId(EXECUTOR);
    return fixture;
  }

  // ------------------------------------------------------------------------------------------
  // Services and callers
  // ------------------------------------------------------------------------------------------

  public DataSource dataSource(DbRole role) {
    return new DriverManagerDataSource(db.jdbcUrl(database), role.roleName(), db.password(role));
  }

  public Transactions controlTx() {
    return new Transactions(dataSource(DbRole.CONTROL));
  }

  public ApprovalService approvals(ApprovalService.Settings settings, Duration grantTtl) {
    return new ApprovalService(
        controlTx(),
        new GrantIssuer(new GrantKeys.Signer("grant-test-k1", grantKeys.getPrivate()), grantTtl),
        settings);
  }

  public ApprovalService approvals() {
    return approvals(
        new ApprovalService.Settings(Duration.ofMinutes(15), 100, 1_000), Duration.ofMinutes(5));
  }

  public TaskAdministration tasks(Duration expansionDelay) {
    return new TaskAdministration(controlTx(), new TaskAdministration.Settings(expansionDelay));
  }

  /** An authenticated human (the OIDC path is tested separately; the mapping is real). */
  public static HumanPrincipal human(String tenant, String principal, MfaAssurance mfa) {
    String subject = "sub-" + principal.substring(principal.indexOf('-') + 1);
    return new HumanPrincipal(
        new TenantId(tenant),
        new PrincipalId(principal),
        new VerifiedHuman(
            ISSUER, subject, Instant.now().minusSeconds(30), mfa, Instant.now().plusSeconds(300)));
  }

  public static HumanPrincipal human(String principal) {
    return human(
        principal.equals(DAVE) ? OTHER_TENANT : TENANT,
        principal,
        MfaAssurance.DEVELOPMENT_SIMULATED);
  }

  // ------------------------------------------------------------------------------------------
  // SQL helpers
  // ------------------------------------------------------------------------------------------

  public Connection connect(DbRole role) throws SQLException {
    return db.connect(role, database);
  }

  public void owner(String sql, Object... args) throws SQLException {
    as(DbRole.MIGRATOR, sql, args);
  }

  public void as(DbRole role, String sql, Object... args) throws SQLException {
    try (Connection c = connect(role);
        PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      s.execute();
    }
  }

  public Object single(String sql, Object... args) throws SQLException {
    List<List<Object>> rows = query(sql, args);
    if (rows.size() != 1) {
      throw new IllegalStateException("expected one row, got " + rows.size());
    }
    return rows.get(0).get(0);
  }

  public long count(String sql, Object... args) throws SQLException {
    return ((Number) single(sql, args)).longValue();
  }

  public List<List<Object>> query(String sql, Object... args) throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR);
        PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      try (ResultSet r = s.executeQuery()) {
        List<List<Object>> out = new ArrayList<>();
        int n = r.getMetaData().getColumnCount();
        while (r.next()) {
          List<Object> row = new ArrayList<>();
          for (int i = 1; i <= n; i++) {
            row.add(r.getObject(i));
          }
          out.add(row);
        }
        return out;
      }
    }
  }

  private static void bind(PreparedStatement s, Object... args) throws SQLException {
    for (int i = 0; i < args.length; i++) {
      if (args[i] instanceof Instant instant) {
        s.setTimestamp(i + 1, Timestamp.from(instant));
      } else {
        s.setObject(i + 1, args[i]);
      }
    }
  }
}
