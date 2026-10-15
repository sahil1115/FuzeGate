package dev.fuzegate.broker.budget;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.broker.budget.JdbcBudgetLedger.Applied;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.Denied;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.Refused;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.ReservationRequest;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.ReserveOutcome;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.Reserved;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.Unchanged;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResolvedDestination;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.ReservationState;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import dev.fuzegate.domain.adapter.AdapterSupport;
import dev.fuzegate.domain.budget.BudgetPolicy;
import dev.fuzegate.domain.budget.BudgetRejection;
import dev.fuzegate.domain.budget.CostDeclaration;
import dev.fuzegate.domain.budget.PilotBudget;
import dev.fuzegate.domain.budget.ReservationPlanner;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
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
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.sql.DataSource;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * The budget ledger against real PostgreSQL (migration V6, ADR-0011), with the broker role for the
 * ledger, the owning role standing in for the executor and reconciler (Phases 8–10), and the
 * supervisor role as the operator view. Concurrency tests use two independent ledger instances (two
 * workers, two connection pools) released together by a barrier, and assert committed totals, never
 * timings. Runs in its own database because one test back-dates reservations.
 */
@Tag("INV-07")
@Tag("AT-BUD-01")
@Tag("TINV-08")
class JdbcBudgetLedgerIT {

  private static final String CHECK_VIOLATION = "23514";
  private static final String INSUFFICIENT_PRIVILEGE = "42501";
  private static final String FEATURE_NOT_SUPPORTED = "0A000";
  private static final String DIGEST = SampleContracts.ZERO_DIGEST.value();
  private static final Optional<ExternalRef> CARD = Optional.of(new ExternalRef("pi-card-A-0001"));
  private static final String PRINCIPAL = "user-support-lead-01";
  private static final String WORKLOAD = "wl-support-a";

  /**
   * The payments adapter's reviewed declarations, repeated here because adapters are deliberately
   * not on the broker's classpath (INV-02, {@code BrokerClasspathTest}); {@code RefundAdapterTest}
   * pins the originals to the same values.
   */
  private static final AdapterId PAYMENTS = new AdapterId("payments");

  private static final AdapterSupport SUPPORT =
      new AdapterSupport(
          PAYMENTS,
          Operation.REFUND_CREATE,
          AdapterSupport.ConditionalWrite.RESOURCE_VERSION,
          AdapterSupport.Idempotency.PROVIDER_KEY,
          Optional.of(Duration.ofDays(7)),
          AdapterSupport.Receipts.PROVIDER_REFERENCE,
          AdapterSupport.Lookup.BY_IDEMPOTENCY_KEY,
          AdapterSupport.Cancellation.NONE,
          new AdapterSupport.EffectLimit(Optional.of(new Money(10_000, "USD")), 1),
          true);

  private static final CostDeclaration COST =
      new CostDeclaration(
          PAYMENTS,
          Operation.REFUND_CREATE,
          CostDeclaration.CostBasis.EXACT_REQUESTED_AMOUNT,
          Duration.ZERO);

  private final PostgresFixture db = PostgresFixture.shared();
  private final String database = db.migratedDatabase("fuzegate_budget");
  private final JdbcBudgetLedger ledger = new JdbcBudgetLedger(dataSource(DbRole.BROKER));
  private final JdbcBudgetLedger secondWorker = new JdbcBudgetLedger(dataSource(DbRole.BROKER));
  private final Map<String, String> downstreamKeys = new ConcurrentHashMap<>();

  private DataSource dataSource(DbRole role) {
    return new DriverManagerDataSource(db.jdbcUrl(database), role.roleName(), db.password(role));
  }

  // ------------------------------------------------------------------------------ fixtures

  private static Money usd(long minor) {
    return new Money(minor, "USD");
  }

  private static TaskCeilings ceilings(long total, long effects, long recipients, long retries) {
    return new TaskCeilings(
        Optional.of(usd(total)),
        Optional.of(usd(Math.min(total, 10_000))),
        effects,
        effects,
        recipients,
        effects,
        retries,
        3_600);
  }

  private static void exec(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      s.execute();
    }
  }

  private void owner(String sql, Object... args) throws SQLException {
    try (Connection c = db.connect(DbRole.MIGRATOR, database)) {
      exec(c, sql, args);
    }
  }

  private long single(DbRole role, String sql, Object... args) throws SQLException {
    try (Connection c = db.connect(role, database);
        PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (ResultSet rows = s.executeQuery()) {
        assertThat(rows.next()).as(sql).isTrue();
        return rows.getLong(1);
      }
    }
  }

  private void rejected(String sqlState, DbRole role, String sql, Object... args) {
    assertThatThrownBy(
            () -> {
              try (Connection c = db.connect(role, database)) {
                exec(c, sql, args);
              }
            })
        .as(sql)
        .isInstanceOf(SQLException.class)
        .extracting(e -> ((SQLException) e).getSQLState())
        .isEqualTo(sqlState);
  }

  /** A fresh synthetic tenant with the pilot policies, adjusted by {@code overrides}. */
  private String tenant(Map<String, Long> overrides, int maxNoProgress) throws SQLException {
    String tenant = "tenant-bud-" + UUID.randomUUID().toString().substring(0, 8);
    for (BudgetPolicy p : PilotBudget.policies("USD")) {
      String key = p.dimension().name() + "/" + p.unit().name();
      owner(
          "insert into fuzegate.budget_policies (tenant_id, dimension, unit, currency, period,"
              + " limit_amount) values (?, ?, ?, ?, ?, ?)",
          tenant,
          p.dimension().wire(),
          p.unit().wire(),
          p.currencyColumn(),
          p.period().name(),
          overrides.getOrDefault(key, p.limit()));
    }
    owner(
        "insert into fuzegate.budget_settings (tenant_id, reservation_ttl_seconds,"
            + " max_consecutive_no_progress) values (?, 300, ?)",
        tenant,
        maxNoProgress);
    return tenant;
  }

  private String tenant() throws SQLException {
    return tenant(Map.of(), PilotBudget.MAX_CONSECUTIVE_NO_PROGRESS);
  }

  /** Overrides that lift every concurrency and count limit, isolating money. */
  private static Map<String, Long> moneyOnly(Map<String, Long> extra) {
    Map<String, Long> m = new java.util.HashMap<>(extra);
    for (String dim : List.of("TENANT", "USER", "RUN", "TOOL", "DESTINATION")) {
      m.putIfAbsent(dim + "/IN_FLIGHT", 1_000L);
    }
    for (String dim : List.of("TASK", "ROOT_LINEAGE")) {
      for (String unit : List.of("EFFECTS", "IRREVERSIBLE_EFFECTS", "RECORDS", "RECIPIENTS")) {
        m.putIfAbsent(dim + "/" + unit, 1_000L);
      }
    }
    m.putIfAbsent("TENANT/EFFECTS", 1_000L);
    return m;
  }

  private static TaskContract contract(
      String tenant, TaskId task, long version, TaskCeilings ceilings) {
    TaskContract c = SampleContracts.taskContract();
    Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
    return new TaskContract(
        task,
        version,
        new TenantId(tenant),
        c.initiatingPrincipal(),
        c.workloads(),
        new TaskLineage(Optional.empty(), task),
        c.environment(),
        c.objective(),
        c.allowedOperations(),
        c.prohibitedOperations(),
        c.resources(),
        c.destinations(),
        ceilings,
        c.approvalObligations(),
        new ValidityWindow(now.minus(Duration.ofHours(1)), now.plus(Duration.ofDays(1))),
        c.completionConditions(),
        c.provenance());
  }

  private void version(TaskContract contract) throws SQLException {
    owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, ?, ?, ?, ?, 'SANDBOX', ?)",
        contract.taskId().value(),
        contract.contractVersion(),
        contract.tenant().value(),
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(contract.toJson()));
  }

  private void event(TaskId task, String tenant, String from, String to, long gen, Instant at)
      throws SQLException {
    owner(
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, 1, ?, ?, ?, ?, 'TRUSTED_WORKFLOW', 'wf-it', 'IT', ?,"
            + " '\\x7b7d'::bytea)",
        "evt-" + UUID.randomUUID(),
        tenant,
        task.value(),
        from,
        to,
        gen - 1,
        gen,
        Timestamp.from(at));
  }

  /** An ACTIVE task (generation 2) activated at {@code activatedAt}. */
  private TaskContract task(String tenant, TaskCeilings ceilings, Instant activatedAt)
      throws SQLException {
    TaskId id = new TaskId("task-bud-" + UUID.randomUUID());
    TaskContract contract = contract(tenant, id, 1, ceilings);
    version(contract);
    owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        tenant,
        id.value());
    event(id, tenant, null, "DRAFT", 1, activatedAt.minusSeconds(1));
    owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    event(id, tenant, "DRAFT", "ACTIVE", 2, activatedAt);
    return contract;
  }

  private TaskContract task(String tenant, TaskCeilings ceilings) throws SQLException {
    return task(tenant, ceilings, Instant.now().minusSeconds(60));
  }

  /** A READY refund action bound to the contract version at the given generation. */
  private ResolvedAction ready(
      TaskContract contract, long generation, String run, String principal, long minor)
      throws SQLException {
    String tenant = contract.tenant().value();
    String actionId = "act-bud-" + UUID.randomUUID();
    String callerKey = "idem-" + UUID.randomUUID();
    // LUW-P2 (R1): every refund reservation claims its order and payment, so each synthetic action
    // names its own. A recipient (CARD_X, ...) is passed separately and may still be shared.
    String targetSuffix = UUID.randomUUID().toString().substring(0, 12);
    String order = "order-bud-" + targetSuffix;
    String payment = "pay-bud-" + targetSuffix;
    ResolvedAction action =
        new ResolvedAction(
            new ActionId(actionId),
            new RequestId("req-" + UUID.randomUUID()),
            new IdempotencyKey(callerKey),
            SampleContracts.ZERO_DIGEST,
            new ActionIdentity(
                new TenantId(tenant),
                new PrincipalId(principal),
                new WorkloadId(WORKLOAD),
                new RunId(run),
                Optional.empty(),
                List.of()),
            new TaskBindingRef(
                contract.taskId(), contract.contractVersion(), contract.contractDigest()),
            PAYMENTS,
            new RefundCreateArguments(new ResourceId(order), usd(minor), RefundReason.DAMAGED),
            List.of(
                new ResourceRef(ResourceKind.ORDER, new ResourceId(order)),
                new ResourceRef(ResourceKind.PAYMENT, new ResourceId(payment))),
            Optional.of(
                new ResolvedDestination(
                    new DestinationId("dest-synthetic-payments"),
                    DestinationClass.PAYMENT_PROVIDER)),
            List.of(Capability.SPEND_MONEY),
            List.of(DataClass.PAYMENT),
            new EffectEstimate(Optional.of(usd(minor)), 1, 1, 0, Reversibility.IRREVERSIBLE, true),
            SampleContracts.T0);
    String downstream = "fgk-" + UUID.randomUUID().toString().replace("-", "");
    try (Connection c = db.connect(DbRole.MIGRATOR, database)) {
      exec(
          c,
          "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
              + " idempotency_key, request_digest, state) values (?, ?, 'refund.create', ?, ?, ?,"
              + " 'PROPOSED')",
          actionId,
          tenant,
          action.requestId().value(),
          callerKey,
          DIGEST);
      exec(
          c,
          "insert into fuzegate.idempotency_records (tenant_id, principal_id, workload_id,"
              + " operation, idempotency_key, request_digest, action_id, downstream_key,"
              + " created_at, resend_deadline, expires_at) values (?, ?, ?, 'refund.create', ?,"
              + " ?, ?, ?, now(), now() + interval '6 days', now() + interval '8 days')",
          tenant,
          principal,
          WORKLOAD,
          callerKey,
          DIGEST,
          actionId,
          downstream);
      exec(
          c,
          "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = ?,"
              + " contract_digest = ?, lifecycle_generation = ? where action_id = ?",
          action.actionDigest().value(),
          contract.taskId().value(),
          contract.contractVersion(),
          contract.contractDigest().value(),
          generation,
          actionId);
    }
    downstreamKeys.put(actionId, downstream);
    move(action, "VALIDATED", "READY");
    return action;
  }

  private ResolvedAction ready(TaskContract contract, String run, long minor) throws SQLException {
    return ready(contract, 2, run, PRINCIPAL, minor);
  }

  /** Moves an action as the owning role (standing in for the executor or reconciler). */
  private void move(ResolvedAction action, String... states) throws SQLException {
    for (String state : states) {
      owner(
          "update fuzegate.actions set state = ?, state_version = state_version + 1"
              + " where action_id = ?",
          state,
          action.actionId().value());
    }
  }

  private ReserveOutcome reserve(JdbcBudgetLedger worker, ResolvedAction action) {
    return worker.reserve(new ReservationRequest(action, SUPPORT, COST, CARD));
  }

  private ReserveOutcome reserve(ResolvedAction action) {
    return reserve(ledger, action);
  }

  /** The executor's successful path, then settlement at the reserved amounts. */
  private void succeed(ResolvedAction action) throws SQLException {
    move(action, "INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED");
    assertThat(
            ledger.settle(
                action.actionId(),
                action.effect().maxAmount(),
                OptionalLong.of(action.effect().maxRecords())))
        .isEqualTo(new Applied(ReservationState.SETTLED));
  }

  private static String account(
      String tenant, ReservationDimension dim, String key, QuantityUnit unit, String period) {
    return tenant
        + "|"
        + dim.wire()
        + "|"
        + key
        + "|"
        + unit.wire()
        + "|"
        + (unit == QuantityUnit.MONEY_MINOR_UNITS ? "USD" : "-")
        + "|"
        + period;
  }

  private static String taskMoney(TaskContract c) {
    return account(
        c.tenant().value(),
        ReservationDimension.TASK,
        c.taskId().value(),
        QuantityUnit.MONEY_MINOR_UNITS,
        "ALL");
  }

  private long reserved(String account) throws SQLException {
    return single(
        DbRole.MIGRATOR,
        "select reserved_amount from fuzegate.budget_accounts where account_id = ?",
        account);
  }

  private long consumed(String account) throws SQLException {
    return single(
        DbRole.MIGRATOR,
        "select consumed_amount from fuzegate.budget_accounts where account_id = ?",
        account);
  }

  private String reservationState(ResolvedAction action) throws SQLException {
    try (Connection c = db.connect(DbRole.MIGRATOR, database);
        PreparedStatement s =
            c.prepareStatement("select state from fuzegate.reservations where action_id = ?")) {
      s.setString(1, action.actionId().value());
      try (ResultSet rows = s.executeQuery()) {
        return rows.next() ? rows.getString(1) : "NONE";
      }
    }
  }

  private void noAccountOverItsLimit() throws SQLException {
    assertThat(
            single(
                DbRole.MIGRATOR,
                "select count(*) from fuzegate.budget_accounts"
                    + " where reserved_amount + consumed_amount > limit_amount"
                    + " or reserved_amount < 0 or consumed_amount < 0"))
        .isZero();
  }

  /** Runs the actions' reservations concurrently on two workers, released by one barrier. */
  private List<ReserveOutcome> race(List<ResolvedAction> actions) throws Exception {
    CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(actions.size());
    try {
      List<Future<ReserveOutcome>> futures = new ArrayList<>();
      for (int i = 0; i < actions.size(); i++) {
        ResolvedAction action = actions.get(i);
        JdbcBudgetLedger worker = i % 2 == 0 ? ledger : secondWorker;
        futures.add(
            pool.submit(
                () -> {
                  start.await();
                  return reserve(worker, action);
                }));
      }
      start.countDown();
      List<ReserveOutcome> outcomes = new ArrayList<>();
      for (Future<ReserveOutcome> f : futures) {
        outcomes.add(f.get());
      }
      return outcomes;
    } finally {
      pool.shutdownNow();
    }
  }

  // ------------------------------------------------------------------------------ tests

  @Test
  @Tag("AT-BUD-02")
  @Tag("ADV-07")
  void parallelRefundReservationsNeverExceedTheSharedTaskCapacity() throws Exception {
    String tenant = tenant(moneyOnly(Map.of()), 5);
    TaskContract contract = task(tenant, ceilings(15_000, 1_000, 1_000, 2)); // 150.00
    List<ResolvedAction> actions = new ArrayList<>();
    for (int i = 0; i < 16; i++) {
      actions.add(ready(contract, "run-" + i, 3_000)); // 16 x 30.00, each in its own run
    }
    List<ReserveOutcome> outcomes = race(actions);
    assertThat(outcomes.stream().filter(o -> o instanceof Reserved)).hasSize(5);
    assertThat(outcomes.stream().filter(o -> !(o instanceof Reserved)))
        .allMatch(o -> o.equals(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED)));
    assertThat(reserved(taskMoney(contract))).isEqualTo(15_000);
    assertThat(
            single(
                DbRole.MIGRATOR,
                "select count(*) from fuzegate.actions where task_id = ? and state = 'RESERVED'",
                contract.taskId().value()))
        .isEqualTo(5);
    assertThat(
            single(
                DbRole.MIGRATOR,
                "select coalesce(sum(amount_minor), 0) from fuzegate.side_effect_ledger"
                    + " where task_id = ?",
                contract.taskId().value()))
        .isEqualTo(15_000);
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-02")
  @Tag("AT-TASK-17")
  void parallelTasksCannotTogetherExceedTheTenantCap() throws Exception {
    String tenant = tenant(moneyOnly(Map.of("TENANT/MONEY_MINOR_UNITS", 10_000L)), 5);
    List<ResolvedAction> actions = new ArrayList<>();
    for (int i = 0; i < 8; i++) {
      // Eight separate tasks, each well inside its own ceiling.
      actions.add(ready(task(tenant, ceilings(15_000, 1_000, 1_000, 2)), "run-" + i, 3_000));
    }
    List<ReserveOutcome> outcomes = race(actions);
    assertThat(outcomes.stream().filter(o -> o instanceof Reserved)).hasSize(3);
    assertThat(outcomes.stream().filter(o -> !(o instanceof Reserved)))
        .allMatch(o -> o.equals(new Denied(BudgetRejection.COMPANY_LIMIT_EXCEEDED)));
    // The tenant's daily money account (its window key comes from the database clock).
    assertThat(
            single(
                DbRole.MIGRATOR,
                "select reserved_amount from fuzegate.budget_accounts where tenant_id = ?"
                    + " and dimension = 'TENANT' and unit = 'MONEY_MINOR_UNITS'",
                tenant))
        .isEqualTo(9_000);
    noAccountOverItsLimit();
  }

  /**
   * Checkpoint B2 defect B2-D1: concurrent first reservations that create the same fresh shared
   * accounts must all succeed. Before the fix, account creation used {@code ON CONFLICT
   * (account_id)}, which arbitrates only the primary key; two creators could then collide on the
   * equivalent (tenant, dimension, key, unit, currency, period) unique key with 23505, which was
   * reported as BUDGET_UNAVAILABLE. The race is inside one statement, so this test is a stress test
   * (20 rounds of 8 creators, fresh accounts every round), not a deterministic interleaving.
   */
  @Test
  @Tag("AT-BUD-02")
  void concurrentFirstReservationsCreatingTheSameAccountsNeverFailSpuriously() throws Exception {
    List<String> spurious = new ArrayList<>();
    for (int round = 0; round < 20; round++) {
      String tenant = tenant(moneyOnly(Map.of()), 100);
      TaskContract contract = task(tenant, ceilings(15_000, 100, 100, 2));
      List<ResolvedAction> actions = new ArrayList<>();
      for (int i = 0; i < 8; i++) {
        actions.add(ready(contract, "run-" + round + "-" + i, 100));
      }
      List<ReserveOutcome> outcomes = race(actions);
      for (ReserveOutcome o : outcomes) {
        if (!(o instanceof Reserved)) {
          spurious.add("round " + round + ": " + o);
        }
      }
    }
    assertThat(spurious).isEmpty();
    noAccountOverItsLimit();
  }

  @Test
  void concurrentRetriesOfOneActionReserveOnce() throws Exception {
    String tenant = tenant(moneyOnly(Map.of()), 5);
    TaskContract contract = task(tenant, ceilings(15_000, 10, 10, 2));
    ResolvedAction action = ready(contract, "run-1", 2_500);
    List<ReserveOutcome> outcomes = race(java.util.Collections.nCopies(8, action));
    assertThat(outcomes.stream().filter(o -> o instanceof Reserved)).hasSize(1);
    assertThat(outcomes.stream().filter(o -> o instanceof JdbcBudgetLedger.AlreadyReserved))
        .hasSize(7);
    assertThat(reserved(taskMoney(contract))).isEqualTo(2_500);
  }

  @Test
  @Tag("TASK-10")
  @Tag("AT-BUD-04")
  void severalSmallRefundsCannotExceedTheCumulativeTaskLimits() throws Exception {
    String tenant = tenant();
    // Effects ceiling: three 20.00 refunds settle, the fourth is refused.
    TaskContract byEffects = task(tenant, ceilings(15_000, 3, 2, 2));
    for (int i = 0; i < 3; i++) {
      ResolvedAction a = ready(byEffects, "run-e", 2_000);
      assertThat(reserve(a)).isInstanceOf(Reserved.class);
      succeed(a);
    }
    assertThat(reserve(ready(byEffects, "run-e", 2_000)))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    // Money ceiling 50.00: 20 + 20 settle, another 20 is refused, 10 still fits exactly.
    TaskContract byMoney = task(tenant, ceilings(5_000, 10, 2, 2));
    for (int i = 0; i < 2; i++) {
      ResolvedAction a = ready(byMoney, "run-m", 2_000);
      assertThat(reserve(a)).isInstanceOf(Reserved.class);
      succeed(a);
    }
    assertThat(reserve(ready(byMoney, "run-m", 2_000)))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    ResolvedAction last = ready(byMoney, "run-m", 1_000);
    assertThat(reserve(last)).isInstanceOf(Reserved.class);
    succeed(last);
    assertThat(consumed(taskMoney(byMoney))).isEqualTo(5_000);
    // The side-effect ledger aggregates the task's confirmed effects.
    assertThat(
            single(
                DbRole.SUPERVISOR,
                "select confirmed_amount_minor from fuzegate.task_effect_totals where task_id = ?",
                byMoney.taskId().value()))
        .isEqualTo(5_000);
    assertThat(
            single(
                DbRole.SUPERVISOR,
                "select confirmed_effects from fuzegate.task_effect_totals where task_id = ?",
                byEffects.taskId().value()))
        .isEqualTo(3);
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-03")
  void unknownAndDispatchedHoldsAreNeverReclaimedWhenTheirTtlPasses() throws Exception {
    String tenant = tenant(moneyOnly(Map.of()), 5); // three holds at once: lift concurrency caps
    // Three holds reach the same card while pending; each counts the recipient (ADR-0011 §4).
    TaskContract contract = task(tenant, ceilings(15_000, 3, 3, 2));
    ResolvedAction unused = ready(contract, "run-a", 1_000);
    ResolvedAction dispatched = ready(contract, "run-b", 2_000);
    ResolvedAction unknown = ready(contract, "run-c", 3_000);
    for (ResolvedAction a : List.of(unused, dispatched, unknown)) {
      assertThat(reserve(a)).isInstanceOf(Reserved.class);
    }
    move(dispatched, "INTENT_COMMITTED");
    String intent =
        "insert into fuzegate.execution_intents (intent_id, action_id, attempt_number, tenant_id,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, envelope_digest,"
            + " reservation_id, provider_idempotency_key, committed_at, canonical_body)"
            + " select ?, action_id, 1, tenant_id, task_id, contract_version, contract_digest,"
            + " lifecycle_generation, ?, reservation_id, ?, now(), '\\x7b7d'::bytea"
            + " from fuzegate.reservations where action_id = ?";
    String intentId = "int-" + UUID.randomUUID();
    owner(
        intent,
        intentId,
        DIGEST,
        downstreamKeys.get(unknown.actionId().value()),
        unknown.actionId().value());
    move(unknown, "INTENT_COMMITTED", "DISPATCHING", "UNKNOWN");
    assertThat(ledger.holdUnknown(unknown.actionId()))
        .isEqualTo(new Applied(ReservationState.HELD_UNKNOWN));

    // Every TTL passes.
    try (Connection c = db.connect(DbRole.MIGRATOR, database)) {
      exec(c, "alter table fuzegate.reservations disable trigger user");
      try {
        exec(
            c,
            "update fuzegate.reservations set expires_at = now() - interval '1 minute'"
                + " where task_id = ?",
            contract.taskId().value());
      } finally {
        exec(c, "alter table fuzegate.reservations enable trigger user");
      }
    }
    // Only the hold of the action that never reached an intent is reclaimed.
    assertThat(ledger.expireStale(100)).isEqualTo(1);
    assertThat(reservationState(unused)).isEqualTo("RELEASED");
    assertThat(reservationState(dispatched)).isEqualTo("HELD");
    assertThat(reservationState(unknown)).isEqualTo("HELD_UNKNOWN");
    assertThat(reserved(taskMoney(contract))).isEqualTo(5_000);
    // Neither the broker nor the expiry path can release them.
    assertThat(ledger.cancelBeforeIntent(dispatched.actionId(), true))
        .isEqualTo(new Refused("NOT_CANCELLABLE_AFTER_INTENT"));
    assertThat(ledger.release(unknown.actionId())).isInstanceOf(Refused.class);
    rejected(
        CHECK_VIOLATION,
        DbRole.BROKER,
        "update fuzegate.reservations set state = 'RELEASED' where action_id = ?",
        unknown.actionId().value());
    // Operators see the uncertain hold, past its TTL and still held.
    assertThat(
            new BudgetStatusReader(dataSource(DbRole.SUPERVISOR))
                .uncertainOutcomes(new TenantId(tenant)))
        .singleElement()
        .satisfies(
            u -> {
              assertThat(u.action()).isEqualTo(unknown.actionId());
              assertThat(u.reservationState()).isEqualTo(ReservationState.HELD_UNKNOWN);
              assertThat(u.pastTtl()).isTrue();
              assertThat(u.amountMinor()).contains(3_000L);
            });
    // Reconciliation without authoritative evidence settles nothing...
    move(unknown, "RECONCILED");
    assertThat(ledger.settle(unknown.actionId(), Optional.of(usd(3_000)), OptionalLong.of(1)))
        .isInstanceOf(Refused.class);
    // ...with a reconciliation receipt of the effect, the hold settles to consumed.
    owner(
        "insert into fuzegate.outcome_receipts (receipt_id, intent_id, action_id, tenant_id,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, outcome, source,"
            + " recorded_at, canonical_body) select ?, ?, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, lifecycle_generation, 'SUCCEEDED',"
            + " 'RECONCILIATION', now(), '\\x7b7d'::bytea from fuzegate.reservations"
            + " where action_id = ?",
        "rcp-" + UUID.randomUUID(),
        intentId,
        unknown.actionId().value());
    assertThat(ledger.settle(unknown.actionId(), Optional.of(usd(3_000)), OptionalLong.of(1)))
        .isEqualTo(new Applied(ReservationState.SETTLED));
    assertThat(ledger.release(unknown.actionId())).isEqualTo(new Refused("ALREADY_SETTLED"));
    assertThat(consumed(taskMoney(contract))).isEqualTo(3_000);
    assertThat(reserved(taskMoney(contract))).isEqualTo(2_000);
  }

  @Test
  @Tag("TASK-07")
  @Tag("AT-TASK-16")
  void retriesRestartsPauseResumeAndNewVersionsNeverResetTheTaskAllowance() throws Exception {
    String tenant = tenant();
    TaskContract v1 = task(tenant, ceilings(10_000, 10, 2, 2)); // 100.00
    ResolvedAction first = ready(v1, "run-1", 6_000);
    assertThat(reserve(first)).isInstanceOf(Reserved.class);
    // A retry of the same action reserves nothing more.
    assertThat(reserve(first)).isInstanceOf(JdbcBudgetLedger.AlreadyReserved.class);
    succeed(first);
    ResolvedAction staleBinding = ready(v1, "run-1", 1_000);
    // Pause and resume (generations 3 and 4), then a new version with a higher ceiling (gen 5).
    owner(
        "update fuzegate.tasks set lifecycle_state = 'PAUSED', lifecycle_generation = 3"
            + " where task_id = ?",
        v1.taskId().value());
    owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 4"
            + " where task_id = ?",
        v1.taskId().value());
    TaskContract v2 = contract(tenant, v1.taskId(), 2, ceilings(15_000, 10, 2, 2)); // 150.00
    version(v2);
    owner(
        "update fuzegate.tasks set current_contract_version = 2, lifecycle_generation = 5"
            + " where task_id = ?",
        v1.taskId().value());
    assertThat(reserve(staleBinding)).isEqualTo(new Denied(BudgetRejection.TASK_STATE_CHANGED));
    // A restarted agent (new run) under the new version still has only 40.00 left.
    assertThat(reserve(ready(v2, 5, "run-restarted", PRINCIPAL, 5_000)))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    ResolvedAction fits = ready(v2, 5, "run-restarted", PRINCIPAL, 4_000);
    assertThat(reserve(fits)).isInstanceOf(Reserved.class);
    assertThat(reserved(taskMoney(v1)) + consumed(taskMoney(v1))).isEqualTo(10_000);
  }

  @Test
  @Tag("AT-TASK-17")
  void aCeilingIncreaseNeedsARecordedChangeAndReleasesNoUnknownHold() throws Exception {
    String tenant = tenant(Map.of("TASK/MONEY_MINOR_UNITS", 5_000L), 5); // company cap 50.00
    TaskContract contract = task(tenant, ceilings(15_000, 10, 2, 2));
    ResolvedAction held = ready(contract, "run-1", 5_000);
    assertThat(reserve(held)).isInstanceOf(Reserved.class);
    move(held, "INTENT_COMMITTED", "DISPATCHING", "UNKNOWN");
    assertThat(ledger.holdUnknown(held.actionId()))
        .isEqualTo(new Applied(ReservationState.HELD_UNKNOWN));
    assertThat(reserve(ready(contract, "run-2", 1_000)))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    String account = taskMoney(contract);
    // Nobody raises a limit without a recorded, authorized change: not the broker...
    rejected(
        INSUFFICIENT_PRIVILEGE,
        DbRole.BROKER,
        "update fuzegate.budget_accounts set limit_amount = 15000 where account_id = ?",
        account);
    // ...and not even the owner.
    rejected(
        INSUFFICIENT_PRIVILEGE,
        DbRole.MIGRATOR,
        "update fuzegate.budget_accounts set limit_amount = 15000 where account_id = ?",
        account);
    try (Connection c = db.connect(DbRole.MIGRATOR, database)) {
      c.setAutoCommit(false);
      exec(
          c,
          "insert into fuzegate.budget_limit_changes (change_id, tenant_id, target, dimension,"
              + " unit, currency, account_id, old_limit, new_limit, authorized_by_type,"
              + " authorized_by_id, approval_ref, reason_code) values (?, ?, 'ACCOUNT', 'TASK',"
              + " 'MONEY_MINOR_UNITS', 'USD', ?, 5000, 15000, 'AUTHORIZED_HUMAN', 'user-finance-01',"
              + " 'apr-limit-1', 'CEILING_INCREASE')",
          "chg-" + UUID.randomUUID(),
          tenant,
          account);
      // A recorded change may raise the limit but never touch reserved or consumed amounts.
      assertThatThrownBy(
              () ->
                  exec(
                      c,
                      "update fuzegate.budget_accounts set limit_amount = 15000,"
                          + " reserved_amount = 0 where account_id = ?",
                      account))
          .isInstanceOf(SQLException.class)
          .extracting(e -> ((SQLException) e).getSQLState())
          .isEqualTo(CHECK_VIOLATION);
      c.rollback();
    }
    try (Connection c = db.connect(DbRole.MIGRATOR, database)) {
      c.setAutoCommit(false);
      exec(
          c,
          "insert into fuzegate.budget_limit_changes (change_id, tenant_id, target, dimension,"
              + " unit, currency, account_id, old_limit, new_limit, authorized_by_type,"
              + " authorized_by_id, approval_ref, reason_code) values (?, ?, 'ACCOUNT', 'TASK',"
              + " 'MONEY_MINOR_UNITS', 'USD', ?, 5000, 15000, 'AUTHORIZED_HUMAN', 'user-finance-01',"
              + " 'apr-limit-1', 'CEILING_INCREASE')",
          "chg-" + UUID.randomUUID(),
          tenant,
          account);
      exec(
          c,
          "update fuzegate.budget_accounts set limit_amount = 15000 where account_id = ?",
          account);
      c.commit();
    }
    // The increase kept the UNKNOWN hold and its history intact...
    assertThat(reservationState(held)).isEqualTo("HELD_UNKNOWN");
    assertThat(reserved(account)).isEqualTo(5_000);
    rejected(INSUFFICIENT_PRIVILEGE, DbRole.MIGRATOR, "delete from fuzegate.budget_limit_changes");
    // ...and now admits more.
    assertThat(reserve(ready(contract, "run-2", 1_000))).isInstanceOf(Reserved.class);
  }

  @Test
  @Tag("AT-TASK-17")
  void newTasksStillDrawFromTheUsersAggregateCap() throws Exception {
    String tenant = tenant(); // user cap 300.00 a day
    for (int i = 0; i < 3; i++) {
      ResolvedAction a = ready(task(tenant, ceilings(15_000, 3, 2, 2)), "run-" + i, 10_000);
      assertThat(reserve(a)).isInstanceOf(Reserved.class);
      succeed(a);
    }
    // A fourth task of the same user, inside its own ceiling, cannot bypass the aggregate cap.
    assertThat(reserve(ready(task(tenant, ceilings(15_000, 3, 2, 2)), "run-4", 1_000)))
        .isEqualTo(new Denied(BudgetRejection.COMPANY_LIMIT_EXCEEDED));
    // Another user of the same tenant is unaffected.
    assertThat(
            reserve(
                ready(task(tenant, ceilings(15_000, 3, 2, 2)), 2, "run-5", "user-other-01", 1_000)))
        .isInstanceOf(Reserved.class);
  }

  @Test
  @Tag("AT-BUD-05")
  void settlementHappensOnceWithinTheReservationAndCountersAreNotWritable() throws Exception {
    String tenant = tenant();
    TaskContract contract = task(tenant, ceilings(15_000, 10, 2, 2));
    ResolvedAction a = ready(contract, "run-1", 2_500);
    assertThat(reserve(a)).isInstanceOf(Reserved.class);
    move(a, "INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED");
    // More than reserved, or another currency, is never settled.
    assertThat(ledger.settle(a.actionId(), Optional.of(usd(2_501)), OptionalLong.of(1)))
        .isEqualTo(new Refused("EXCEEDS_RESERVATION"));
    assertThat(
            ledger.settle(a.actionId(), Optional.of(new Money(2_500, "EUR")), OptionalLong.of(1)))
        .isEqualTo(new Refused("CURRENCY_MISMATCH"));
    assertThat(ledger.settle(a.actionId(), Optional.of(usd(2_000)), OptionalLong.of(1)))
        .isEqualTo(new Applied(ReservationState.SETTLED));
    // Once only: a repeat changes nothing, a release is refused.
    assertThat(ledger.settle(a.actionId(), Optional.of(usd(2_000)), OptionalLong.of(1)))
        .isEqualTo(new Unchanged(ReservationState.SETTLED));
    assertThat(ledger.release(a.actionId())).isEqualTo(new Refused("ALREADY_SETTLED"));
    String account = taskMoney(contract);
    assertThat(consumed(account)).isEqualTo(2_000);
    assertThat(reserved(account)).isZero();
    // Counters are not caller-writable, and even the owner cannot make capacity negative.
    rejected(
        INSUFFICIENT_PRIVILEGE,
        DbRole.BROKER,
        "update fuzegate.budget_accounts set consumed_amount = 0 where account_id = ?",
        account);
    rejected(
        INSUFFICIENT_PRIVILEGE,
        DbRole.BROKER,
        "delete from fuzegate.budget_accounts where account_id = ?",
        account);
    rejected(
        CHECK_VIOLATION,
        DbRole.MIGRATOR,
        "update fuzegate.budget_accounts set consumed_amount = limit_amount + 1"
            + " where account_id = ?",
        account);
    rejected(
        CHECK_VIOLATION,
        DbRole.MIGRATOR,
        "update fuzegate.budget_accounts set reserved_amount = -1 where account_id = ?",
        account);
    // The broker cannot open an account above its policy limit, or without a policy.
    rejected(
        CHECK_VIOLATION,
        DbRole.BROKER,
        "insert into fuzegate.budget_accounts (account_id, tenant_id, dimension, dim_key, unit,"
            + " currency, period, limit_amount) values (?, ?, 'TASK', 'task-x', 'EFFECTS', '-',"
            + " 'ALL', 4)",
        tenant + "|TASK|task-x|EFFECTS|-|ALL",
        tenant);
    rejected(
        CHECK_VIOLATION,
        DbRole.BROKER,
        "insert into fuzegate.budget_accounts (account_id, tenant_id, dimension, dim_key, unit,"
            + " currency, period, limit_amount) values (?, ?, 'TASK', 'task-x', 'BYTES', '-',"
            + " 'ALL', 1)",
        tenant + "|TASK|task-x|BYTES|-|ALL",
        tenant);
    // A line can neither be added to an existing reservation nor re-measured.
    rejected(
        CHECK_VIOLATION,
        DbRole.BROKER,
        "insert into fuzegate.reservation_lines (reservation_id, account_id, dimension, unit,"
            + " semantics, amount, effective_limit) select reservation_id, ?, 'TASK', 'MONEY_MINOR_UNITS',"
            + " 'CONSUMABLE', 0, 0 from fuzegate.reservations where action_id = ?",
        account,
        a.actionId().value());
    rejected(
        CHECK_VIOLATION,
        DbRole.BROKER,
        "update fuzegate.reservation_lines set settled_amount = 0 where reservation_id ="
            + " (select reservation_id from fuzegate.reservations where action_id = ?)"
            + " and account_id = ?",
        a.actionId().value(),
        account);
    assertThat(JdbcBudgetLedger.fits(Long.MAX_VALUE, 1, 1, Long.MAX_VALUE)).isFalse();
    assertThat(JdbcBudgetLedger.fits(1, 1, 1, 3)).isTrue();
    assertThat(JdbcBudgetLedger.fits(1, 1, 2, 3)).isFalse();
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-05")
  void theDatabaseRefusesALineBeyondItsLimitEvenWithoutTheJavaCheck() throws Exception {
    String tenant = tenant();
    TaskContract contract = task(tenant, ceilings(15_000, 10, 2, 2));
    // Open the task account as the ledger would (1,000 of 15,000 reserved).
    assertThat(reserve(ready(contract, "run-0", 1_000))).isInstanceOf(Reserved.class);
    // Then bypass the ledger with raw broker SQL: beyond the account limit, and beyond the
    // narrower contract ceiling carried on the line. Both are refused by the database itself.
    long[][] cases = {{14_001, 1_000_000}, {2_000, 2_500}};
    for (long[] c : cases) {
      ResolvedAction a = ready(contract, "run-" + c[0], 1_000);
      try (Connection broker = db.connect(DbRole.BROKER, database)) {
        broker.setAutoCommit(false);
        // A complete effect's reservation: the ledger entry first (V8), then the lines.
        rawLedger(
            broker,
            rawReservation(broker, a),
            ReservationPlanner.recipientDigest(a, CARD.orElseThrow()).value());
        assertThatThrownBy(
                () ->
                    exec(
                        broker,
                        "insert into fuzegate.reservation_lines (reservation_id, account_id,"
                            + " dimension, unit, semantics, amount, effective_limit) select"
                            + " reservation_id, ?, 'TASK', 'MONEY_MINOR_UNITS', 'CONSUMABLE', ?,"
                            + " ? from fuzegate.reservations where action_id = ?",
                        taskMoney(contract),
                        c[0],
                        c[1],
                        a.actionId().value()))
            .as("amount %d, effective limit %d", c[0], c[1])
            .isInstanceOf(SQLException.class)
            .hasMessageContaining("budget exceeded")
            .extracting(e -> ((SQLException) e).getSQLState())
            .isEqualTo(CHECK_VIOLATION);
        broker.rollback();
      }
    }
    assertThat(reserved(taskMoney(contract))).isEqualTo(1_000);
    noAccountOverItsLimit();
  }

  @Test
  void aReservationIsReleasedOnlyWhenNoEffectIsEstablished() throws Exception {
    String tenant = tenant();
    TaskContract contract = task(tenant, ceilings(15_000, 10, 2, 2));
    ResolvedAction a = ready(contract, "run-1", 2_500);
    assertThat(reserve(a)).isInstanceOf(Reserved.class);
    move(a, "INTENT_COMMITTED", "DISPATCHING");
    assertThat(ledger.release(a.actionId())).isEqualTo(new Refused("NOT_ALLOWED_IN_ACTION_STATE"));
    // The broker cannot declare an executor outcome to free the capacity.
    rejected(
        INSUFFICIENT_PRIVILEGE,
        DbRole.BROKER,
        "update fuzegate.actions set state = 'FAILED_NO_EFFECT', state_version = state_version + 1"
            + " where action_id = ?",
        a.actionId().value());
    move(a, "FAILED_NO_EFFECT");
    assertThat(ledger.release(a.actionId())).isEqualTo(new Applied(ReservationState.RELEASED));
    String run = account(tenant, ReservationDimension.RUN, "run-1", QuantityUnit.COUNT, "ALL");
    String inFlight =
        account(tenant, ReservationDimension.RUN, "run-1", QuantityUnit.IN_FLIGHT, "ALL");
    assertThat(reserved(taskMoney(contract)) + consumed(taskMoney(contract))).isZero();
    assertThat(reserved(inFlight) + consumed(inFlight)).isZero();
    // The attempt still counts as an iteration of the run.
    assertThat(consumed(run)).isEqualTo(1);
    assertThat(
            single(
                DbRole.MIGRATOR,
                "select count(*) from fuzegate.side_effect_ledger where action_id = ?"
                    + " and status = 'NONE'",
                a.actionId().value()))
        .isEqualTo(1);
  }

  @Test
  void runsAreBoundedByIterationsAndByActionsWithoutProgress() throws Exception {
    String tenant = tenant(moneyOnly(Map.of("RUN/COUNT", 4L)), 3);
    TaskContract contract = task(tenant, ceilings(15_000, 10, 2, 2));
    // Three actions in a row end without an effect: the run is stopped.
    for (int i = 0; i < 3; i++) {
      ResolvedAction a = ready(contract, "run-stuck", 1_000);
      assertThat(reserve(a)).isInstanceOf(Reserved.class);
      assertThat(ledger.cancelBeforeIntent(a.actionId(), false))
          .isEqualTo(new Applied(ReservationState.RELEASED));
    }
    assertThat(reserve(ready(contract, "run-stuck", 1_000)))
        .isEqualTo(new Denied(BudgetRejection.NO_PROGRESS_LIMIT));
    // Progress resets the streak, but the iteration cap (4 per run) still holds.
    ResolvedAction ok = ready(contract, "run-busy", 1_000);
    assertThat(reserve(ok)).isInstanceOf(Reserved.class);
    succeed(ok);
    for (int i = 0; i < 3; i++) {
      ResolvedAction a = ready(contract, "run-busy", 1_000);
      assertThat(reserve(a)).isInstanceOf(Reserved.class);
      succeed(a);
    }
    assertThat(reserve(ready(contract, "run-busy", 1_000)))
        .isEqualTo(new Denied(BudgetRejection.COMPANY_LIMIT_EXCEEDED));
  }

  @Test
  @Tag("AT-DELEG-01")
  @Tag("INV-09")
  void delegatedTasksAndChildRunsAreRejected() throws Exception {
    String tenant = tenant();
    TaskContract parent = task(tenant, ceilings(15_000, 10, 2, 2));
    TaskId child = new TaskId("task-child-" + UUID.randomUUID());
    version(contract(tenant, child, 1, ceilings(15_000, 10, 2, 2)));
    rejected(
        FEATURE_NOT_SUPPORTED,
        DbRole.MIGRATOR,
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        child.value(),
        tenant,
        parent.taskId().value());
    String workload = "wl-" + tenant;
    owner(
        "insert into fuzegate.workloads (workload_id, tenant_id, status) values (?, ?, 'ACTIVE')",
        workload,
        tenant);
    rejected(
        CHECK_VIOLATION,
        DbRole.MIGRATOR,
        "insert into fuzegate.runs (run_id, tenant_id, workload_id, initiating_principal,"
            + " environment, status, started_at, expires_at, parent_run_id) values (?, ?, ?, ?,"
            + " 'SANDBOX', 'ACTIVE', now(), now() + interval '1 hour', 'run-parent')",
        "run-child-" + UUID.randomUUID(),
        tenant,
        workload,
        PRINCIPAL);
  }

  @Test
  void executionIntentsNeedAHeldReservationWithinTheRetryAndTimeLimits() throws Exception {
    String tenant = tenant();
    TaskContract contract = task(tenant, ceilings(15_000, 10, 2, 2)); // 2 retries: 3 attempts
    ResolvedAction a = ready(contract, "run-1", 1_000);
    assertThat(reserve(a)).isInstanceOf(Reserved.class);
    String intent =
        "insert into fuzegate.execution_intents (intent_id, action_id, attempt_number, tenant_id,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, envelope_digest,"
            + " reservation_id, provider_idempotency_key, committed_at, canonical_body)"
            + " select ?, action_id, ?, tenant_id, task_id, contract_version, contract_digest,"
            + " lifecycle_generation, ?, reservation_id, ?, now(), '\\x7b7d'::bytea"
            + " from fuzegate.reservations where action_id = ?";
    String key = downstreamKeys.get(a.actionId().value());
    for (int attempt = 1; attempt <= 3; attempt++) {
      owner(intent, "int-" + UUID.randomUUID(), attempt, DIGEST, key, a.actionId().value());
    }
    rejected(
        CHECK_VIOLATION,
        DbRole.MIGRATOR,
        intent,
        "int-" + UUID.randomUUID(),
        4,
        DIGEST,
        key,
        a.actionId().value());
    // After the hold ends, no further attempt can be recorded.
    ResolvedAction b = ready(contract, "run-2", 1_000);
    assertThat(reserve(b)).isInstanceOf(Reserved.class);
    assertThat(ledger.cancelBeforeIntent(b.actionId(), false)).isInstanceOf(Applied.class);
    rejected(
        CHECK_VIOLATION,
        DbRole.MIGRATOR,
        intent,
        "int-" + UUID.randomUUID(),
        1,
        DIGEST,
        downstreamKeys.get(b.actionId().value()),
        b.actionId().value());
    // A task past its wall time (activated two hours ago, one hour allowed) reserves nothing.
    TaskContract old =
        task(tenant, ceilings(15_000, 10, 2, 2), Instant.now().minus(Duration.ofHours(2)));
    assertThat(reserve(ready(old, "run-3", 1_000)))
        .isEqualTo(new Denied(BudgetRejection.TASK_TIME_EXCEEDED));
  }

  // ------------------------------------------------------------ distinct recipients (repair)

  private static final Optional<ExternalRef> CARD_X = CARD;
  private static final Optional<ExternalRef> CARD_Y =
      Optional.of(new ExternalRef("pi-card-A-0002"));
  private static final Optional<ExternalRef> CARD_Z =
      Optional.of(new ExternalRef("pi-card-A-0003"));

  private ReserveOutcome reserve(
      JdbcBudgetLedger worker, ResolvedAction action, Optional<ExternalRef> recipient) {
    return worker.reserve(new ReservationRequest(action, SUPPORT, COST, recipient));
  }

  /** A tenant whose company caps never bind, and a task allowing {@code recipients}. */
  private TaskContract recipientTask(long recipients) throws SQLException {
    return task(tenant(moneyOnly(Map.of()), 100), ceilings(15_000, 100, recipients, 2));
  }

  private String recipientAccount(TaskContract contract, ReservationDimension dimension) {
    return account(
        contract.tenant().value(),
        dimension,
        contract.taskId().value(),
        QuantityUnit.RECIPIENTS,
        "ALL");
  }

  /** Distinct recipients of CONFIRMED effects of the task (the ground truth). */
  private long confirmedRecipients(TaskContract contract) throws SQLException {
    return single(
        DbRole.MIGRATOR,
        "select count(distinct recipient_digest) from fuzegate.side_effect_ledger"
            + " where task_id = ? and status = 'CONFIRMED'",
        contract.taskId().value());
  }

  /** Commits an execution intent (attempt 1, stored downstream key) while the hold is HELD. */
  private String intent(ResolvedAction action) throws SQLException {
    String intentId = "int-" + UUID.randomUUID();
    owner(
        "insert into fuzegate.execution_intents (intent_id, action_id, attempt_number, tenant_id,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, envelope_digest,"
            + " reservation_id, provider_idempotency_key, committed_at, canonical_body)"
            + " select ?, action_id, 1, tenant_id, task_id, contract_version, contract_digest,"
            + " lifecycle_generation, ?, reservation_id, ?, now(), '\\x7b7d'::bytea"
            + " from fuzegate.reservations where action_id = ?",
        intentId,
        DIGEST,
        downstreamKeys.get(action.actionId().value()),
        action.actionId().value());
    return intentId;
  }

  /** Authoritative reconciliation evidence for an UNKNOWN action, then RECONCILED. */
  private void reconcile(ResolvedAction action, String intentId, String outcome)
      throws SQLException {
    owner(
        "insert into fuzegate.outcome_receipts (receipt_id, intent_id, action_id, tenant_id,"
            + " task_id, contract_version, contract_digest, lifecycle_generation, outcome, source,"
            + " recorded_at, canonical_body) select ?, ?, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, lifecycle_generation, ?, 'RECONCILIATION',"
            + " now(), '\\x7b7d'::bytea from fuzegate.reservations where action_id = ?",
        "rcp-" + UUID.randomUUID(),
        intentId,
        outcome,
        action.actionId().value());
    move(action, "RECONCILED");
  }

  private void cancel(ResolvedAction action) {
    assertThat(ledger.cancelBeforeIntent(action.actionId(), false))
        .isEqualTo(new Applied(ReservationState.RELEASED));
  }

  @Test
  @Tag("TASK-10")
  @Tag("AT-BUD-04")
  void aReleasedPendingDuplicateNeverLetsANewRecipientExceedTheCeiling() throws Exception {
    TaskContract contract = recipientTask(1);
    ResolvedAction a = ready(contract, "run-a", 1_000);
    ResolvedAction b = ready(contract, "run-b", 1_000);
    ResolvedAction c = ready(contract, "run-c", 1_000);
    assertThat(reserve(ledger, a, CARD_X)).isInstanceOf(Reserved.class);
    // B names the same recipient while A is only pending: A's hold may still be released, so B
    // must count the recipient itself. With one recipient allowed it does not fit (pending
    // duplicates are counted conservatively, once per pending effect).
    assertThat(reserve(ledger, b, CARD_X))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    // A is cancelled before any intent; its hold is released.
    cancel(a);
    // B now reserves, and succeeds.
    assertThat(reserve(ledger, b, CARD_X)).isInstanceOf(Reserved.class);
    succeed(b);
    assertThat(consumed(recipientAccount(contract, ReservationDimension.TASK))).isEqualTo(1);
    assertThat(consumed(recipientAccount(contract, ReservationDimension.ROOT_LINEAGE)))
        .isEqualTo(1);
    // C for another recipient must be denied: X is affected, and only one recipient is allowed.
    assertThat(reserve(ledger, c, CARD_Y))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    assertThat(confirmedRecipients(contract)).isEqualTo(1);
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-04")
  void pendingDuplicatesAreEachCountedAndSettleToOneRecipient() throws Exception {
    TaskContract contract = recipientTask(2);
    ResolvedAction a = ready(contract, "run-a", 1_000);
    ResolvedAction b = ready(contract, "run-b", 1_000);
    ResolvedAction c = ready(contract, "run-c", 1_000);
    ResolvedAction d = ready(contract, "run-d", 1_000);
    String task = recipientAccount(contract, ReservationDimension.TASK);
    assertThat(reserve(ledger, a, CARD_X)).isInstanceOf(Reserved.class);
    assertThat(reserve(ledger, b, CARD_X)).isInstanceOf(Reserved.class);
    assertThat(reserved(task)).isEqualTo(2); // conservative while both are pending
    assertThat(reserve(ledger, c, CARD_Y))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    cancel(a);
    succeed(b);
    assertThat(reserved(task)).isZero();
    assertThat(consumed(task)).isEqualTo(1);
    assertThat(reserve(ledger, c, CARD_Y)).isInstanceOf(Reserved.class);
    succeed(c);
    assertThat(consumed(task)).isEqualTo(2);
    assertThat(reserve(ledger, d, CARD_Z))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    assertThat(confirmedRecipients(contract)).isEqualTo(2);
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-03")
  @Tag("AT-BUD-04")
  void anUnknownReconciledAsNoEffectLeavesTheSurvivingEffectCounted() throws Exception {
    TaskContract strict = recipientTask(1);
    ResolvedAction held = ready(strict, "run-a", 1_000);
    assertThat(reserve(ledger, held, CARD_X)).isInstanceOf(Reserved.class);
    move(held, "INTENT_COMMITTED", "DISPATCHING", "UNKNOWN");
    assertThat(ledger.holdUnknown(held.actionId()))
        .isEqualTo(new Applied(ReservationState.HELD_UNKNOWN));
    // An UNKNOWN effect is not a confirmed recipient: another effect to X must count it too.
    assertThat(reserve(ledger, ready(strict, "run-b", 1_000), CARD_X))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));

    TaskContract contract = recipientTask(2);
    ResolvedAction a = ready(contract, "run-a", 1_000);
    ResolvedAction b = ready(contract, "run-b", 1_000);
    String task = recipientAccount(contract, ReservationDimension.TASK);
    assertThat(reserve(ledger, a, CARD_X)).isInstanceOf(Reserved.class);
    String intentId = intent(a);
    move(a, "INTENT_COMMITTED", "DISPATCHING", "UNKNOWN");
    assertThat(ledger.holdUnknown(a.actionId()))
        .isEqualTo(new Applied(ReservationState.HELD_UNKNOWN));
    assertThat(reserve(ledger, b, CARD_X)).isInstanceOf(Reserved.class);
    assertThat(reserved(task)).isEqualTo(2);
    // Reconciliation proves A had no effect: its hold is released...
    reconcile(a, intentId, "FAILED_NO_EFFECT");
    assertThat(ledger.release(a.actionId())).isEqualTo(new Applied(ReservationState.RELEASED));
    // ...and B, which still reaches X, keeps X counted.
    assertThat(reserved(task)).isEqualTo(1);
    succeed(b);
    assertThat(consumed(task)).isEqualTo(1);
    ResolvedAction c = ready(contract, "run-c", 1_000);
    assertThat(reserve(ledger, c, CARD_Y)).isInstanceOf(Reserved.class);
    succeed(c);
    assertThat(reserve(ledger, ready(contract, "run-d", 1_000), CARD_Z))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    assertThat(confirmedRecipients(contract)).isEqualTo(2);
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-04")
  void aConfirmedRecipientIsReusedWithoutNewCapacity() throws Exception {
    TaskContract contract = recipientTask(1);
    String task = recipientAccount(contract, ReservationDimension.TASK);
    ResolvedAction a = ready(contract, "run-a", 1_000);
    assertThat(reserve(ledger, a, CARD_X)).isInstanceOf(Reserved.class);
    succeed(a);
    // X is confirmed, and confirmations are final: another effect to X needs no new capacity.
    ResolvedAction b = ready(contract, "run-b", 1_000);
    assertThat(reserve(ledger, b, CARD_X)).isInstanceOf(Reserved.class);
    assertThat(reserve(ledger, b, CARD_X))
        .isInstanceOf(JdbcBudgetLedger.AlreadyReserved.class); // a retry reserves nothing more
    assertThat(reserved(task)).isZero();
    assertThat(reserve(ledger, ready(contract, "run-c", 1_000), CARD_Y))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    succeed(b);
    assertThat(consumed(task)).isEqualTo(1);
    assertThat(confirmedRecipients(contract)).isEqualTo(1);
  }

  @Test
  @Tag("AT-BUD-02")
  @Tag("AT-BUD-04")
  void concurrentSettlementsToOneRecipientCountItOnce() throws Exception {
    for (int round = 0; round < 4; round++) {
      TaskContract contract = recipientTask(2);
      String task = recipientAccount(contract, ReservationDimension.TASK);
      ResolvedAction a = ready(contract, "run-a", 1_000);
      ResolvedAction b = ready(contract, "run-b", 1_000);
      assertThat(reserve(ledger, a, CARD_X)).isInstanceOf(Reserved.class);
      assertThat(reserve(ledger, b, CARD_X)).isInstanceOf(Reserved.class);
      move(a, "INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED");
      move(b, "INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED");
      CountDownLatch start = new CountDownLatch(1);
      ExecutorService pool = Executors.newFixedThreadPool(2);
      try {
        List<Future<JdbcBudgetLedger.Resolution>> settled = new ArrayList<>();
        for (Object[] w : new Object[][] {{ledger, a}, {secondWorker, b}}) {
          JdbcBudgetLedger worker = (JdbcBudgetLedger) w[0];
          ResolvedAction action = (ResolvedAction) w[1];
          settled.add(
              pool.submit(
                  () -> {
                    start.await();
                    return worker.settle(
                        action.actionId(), Optional.of(usd(1_000)), OptionalLong.of(1));
                  }));
        }
        start.countDown();
        for (Future<JdbcBudgetLedger.Resolution> f : settled) {
          assertThat(f.get()).isEqualTo(new Applied(ReservationState.SETTLED));
        }
      } finally {
        pool.shutdownNow();
      }
      assertThat(consumed(task)).as("round %d", round).isEqualTo(1);
      assertThat(reserved(task)).isZero();
      assertThat(confirmedRecipients(contract)).isEqualTo(1);
      // The second allowed recipient is still available; a third is not.
      ResolvedAction c = ready(contract, "run-c", 1_000);
      assertThat(reserve(ledger, c, CARD_Y)).isInstanceOf(Reserved.class);
      assertThat(reserve(ledger, ready(contract, "run-d", 1_000), CARD_Z))
          .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    }
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-04")
  @Tag("AT-BUD-05")
  void theDatabaseCountsUnconfirmedRecipientsEvenWithoutTheLedger() throws Exception {
    TaskContract contract = recipientTask(2);
    ResolvedAction pending = ready(contract, "run-a", 1_000);
    assertThat(reserve(ledger, pending, CARD_X)).isInstanceOf(Reserved.class);
    String recipient = ReservationPlanner.recipientDigest(pending, CARD_X.orElseThrow()).value();
    // Raw broker SQL: X is only pending elsewhere, so a zero recipient line is refused.
    ResolvedAction raw = ready(contract, "run-b", 1_000);
    try (Connection broker = db.connect(DbRole.BROKER, database)) {
      broker.setAutoCommit(false);
      String reservation = rawReservation(broker, raw);
      rawLedger(broker, reservation, recipient);
      assertThatThrownBy(
              () ->
                  exec(
                      broker,
                      "insert into fuzegate.reservation_lines (reservation_id, account_id,"
                          + " dimension, unit, semantics, amount, effective_limit) values (?, ?,"
                          + " 'TASK', 'RECIPIENTS', 'CONSUMABLE', 0, 2)",
                      reservation,
                      recipientAccount(contract, ReservationDimension.TASK)))
          .isInstanceOf(SQLException.class)
          .hasMessageContaining("unconfirmed recipient")
          .extracting(e -> ((SQLException) e).getSQLState())
          .isEqualTo(CHECK_VIOLATION);
      broker.rollback();
    }
    // The ledger entry must come before the lines, so a line cannot be charged blind (V8: the
    // line itself is refused; V7 refused only the entry written after it).
    try (Connection broker = db.connect(DbRole.BROKER, database)) {
      broker.setAutoCommit(false);
      String reservation = rawReservation(broker, raw);
      assertThatThrownBy(
              () ->
                  exec(
                      broker,
                      "insert into fuzegate.reservation_lines (reservation_id, account_id,"
                          + " dimension, unit, semantics, amount, effective_limit) values (?, ?,"
                          + " 'TASK', 'RECIPIENTS', 'CONSUMABLE', 0, 2)",
                      reservation,
                      recipientAccount(contract, ReservationDimension.TASK)))
          .isInstanceOf(SQLException.class)
          .hasMessageContaining("ledger entry is written before its reservation lines")
          .extracting(e -> ((SQLException) e).getSQLState())
          .isEqualTo(CHECK_VIOLATION);
      broker.rollback();
    }
    // Settlement cannot measure an unconfirmed recipient as zero.
    move(pending, "INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED");
    rejected(
        CHECK_VIOLATION,
        DbRole.BROKER,
        "update fuzegate.reservation_lines set settled_amount = 0 where reservation_id ="
            + " (select reservation_id from fuzegate.reservations where action_id = ?)"
            + " and unit = 'RECIPIENTS' and dimension = 'TASK'",
        pending.actionId().value());
    assertThat(ledger.settle(pending.actionId(), Optional.of(usd(1_000)), OptionalLong.of(1)))
        .isEqualTo(new Applied(ReservationState.SETTLED));
    assertThat(consumed(recipientAccount(contract, ReservationDimension.TASK))).isEqualTo(1);
  }

  /** Raw broker SQL: moves the action to RESERVED and inserts a HELD reservation for it. */
  private String rawReservation(Connection broker, ResolvedAction action) throws SQLException {
    return rawReservation(broker, action.actionId().value(), action.identity().run().value());
  }

  private static String rawReservation(Connection broker, String action, String run)
      throws SQLException {
    String reservation = "rsv-raw-" + UUID.randomUUID();
    exec(
        broker,
        "update fuzegate.actions set state = 'RESERVED', state_version = state_version + 1"
            + " where action_id = ?",
        action);
    exec(
        broker,
        "insert into fuzegate.reservations (reservation_id, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, root_task_id, state, expires_at,"
            + " canonical_body, run_id, principal_id, workload_id, lifecycle_generation,"
            + " max_attempts, task_deadline) select ?, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, task_id, 'HELD', now() + interval '5 minutes',"
            + " '\\x7b7d'::bytea, ?, ?, ?, lifecycle_generation, 1, now() + interval '1 hour'"
            + " from fuzegate.actions where action_id = ?",
        reservation,
        run,
        PRINCIPAL,
        WORKLOAD,
        action);
    return reservation;
  }

  /** Raw broker SQL: the refund's side-effect ledger entry (10.00 USD) naming {@code recipient}. */
  private static void rawLedger(Connection broker, String reservation, String recipient)
      throws SQLException {
    rawLedger(broker, reservation, "refund.create", "MONEY_MOVEMENT", recipient, 1_000L);
  }

  private static void rawLedger(
      Connection broker,
      String reservation,
      String operation,
      String effectClass,
      String recipient,
      Long amountMinor)
      throws SQLException {
    boolean refund = "refund.create".equals(operation);
    exec(
        broker,
        "insert into fuzegate.side_effect_ledger (action_id, reservation_id, tenant_id,"
            + " root_task_id, task_id, contract_version, run_id, principal_id, workload_id,"
            + " operation, effect_class, capabilities, destination_id, recipient_digest,"
            + " amount_minor, currency, records, irreversible, status) select action_id,"
            + " reservation_id, tenant_id, root_task_id, task_id, contract_version, run_id,"
            + " principal_id, workload_id, ?, ?, ARRAY['SPEND_MONEY'], ?, ?, ?, ?, 1, true,"
            + " 'RESERVED' from fuzegate.reservations where reservation_id = ?",
        operation,
        effectClass,
        refund ? RAW_DESTINATION : null,
        recipient,
        amountMinor,
        amountMinor == null ? null : "USD",
        reservation);
    if (refund) {
      // LUW-P2 (R1): a refund reservation commits only with its two target claims (V26).
      String suffix = UUID.randomUUID().toString().substring(0, 12);
      exec(
          broker,
          "select fuzegate.claim_refund_targets(r.reservation_id, r.action_id, r.tenant_id, ?, ?,"
              + " ?) from fuzegate.reservations r where r.reservation_id = ?",
          RAW_DESTINATION,
          "order-raw-" + suffix,
          "pay-raw-" + suffix,
          reservation);
    }
  }

  private static final String RAW_DESTINATION = "dest-synthetic-payments";

  /** Raw broker SQL: one reservation line. */
  private static void rawLine(
      Connection broker,
      String reservation,
      String account,
      ReservationDimension dimension,
      QuantityUnit unit,
      long amount,
      long effectiveLimit)
      throws SQLException {
    exec(
        broker,
        "insert into fuzegate.reservation_lines (reservation_id, account_id, dimension, unit,"
            + " semantics, amount, effective_limit) values (?, ?, ?, ?, ?, ?, ?)",
        reservation,
        account,
        dimension.wire(),
        unit.wire(),
        switch (unit) {
          case IN_FLIGHT -> "GAUGE";
          case COUNT -> "REQUEST";
          default -> "CONSUMABLE";
        },
        amount,
        effectiveLimit);
  }

  /** Raw broker SQL run in one transaction. */
  @FunctionalInterface
  private interface BrokerWork {
    void run(Connection broker) throws SQLException;
  }

  /**
   * Runs raw broker SQL in one transaction and expects a statement, or the commit, to be refused
   * with a check violation naming {@code message}; nothing is committed.
   */
  private void refusedTransaction(String message, BrokerWork work) {
    assertThatThrownBy(
            () -> {
              try (Connection broker = db.connect(DbRole.BROKER, database)) {
                broker.setAutoCommit(false);
                try {
                  work.run(broker);
                  broker.commit();
                } catch (SQLException e) {
                  broker.rollback();
                  throw e;
                }
              }
            })
        .as(message)
        .isInstanceOf(SQLException.class)
        .hasMessageContaining(message)
        .extracting(e -> ((SQLException) e).getSQLState())
        .isEqualTo(CHECK_VIOLATION);
  }

  /** The id of an account the ledger opened. */
  private String accountOf(String tenant, ReservationDimension dim, String key, QuantityUnit unit)
      throws SQLException {
    try (Connection c = db.connect(DbRole.MIGRATOR, database);
        PreparedStatement s =
            c.prepareStatement(
                "select account_id from fuzegate.budget_accounts where tenant_id = ? and"
                    + " dimension = ? and dim_key = ? and unit = ?")) {
      s.setString(1, tenant);
      s.setString(2, dim.wire());
      s.setString(3, key);
      s.setString(4, unit.wire());
      try (ResultSet rows = s.executeQuery()) {
        assertThat(rows.next()).as("account %s %s %s", dim, key, unit).isTrue();
        return rows.getString(1);
      }
    }
  }

  /** A READY, task-bound support.read action (no durable effect), by raw SQL. */
  private String readyRead(TaskContract contract) throws SQLException {
    String actionId = "act-read-" + UUID.randomUUID();
    owner(
        "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
            + " idempotency_key, request_digest, state) values (?, ?, 'support.read', ?, ?, ?,"
            + " 'PROPOSED')",
        actionId,
        contract.tenant().value(),
        "req-" + UUID.randomUUID(),
        "idem-" + UUID.randomUUID(),
        DIGEST);
    owner(
        "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = ?,"
            + " contract_digest = ?, lifecycle_generation = 2 where action_id = ?",
        DIGEST,
        contract.taskId().value(),
        contract.contractVersion(),
        contract.contractDigest().value(),
        actionId);
    for (String state : List.of("VALIDATED", "READY")) {
      owner(
          "update fuzegate.actions set state = ?, state_version = state_version + 1"
              + " where action_id = ?",
          state,
          actionId);
    }
    return actionId;
  }

  // ------------------------------------------------ Checkpoint B1: reservation completeness (V8)

  @Test
  @Tag("AT-BUD-04")
  @Tag("AT-BUD-05")
  @Tag("TASK-10")
  void anEffectsReservationCommitsOnlyCompleteAndRecordedInTheLedger() throws Exception {
    TaskContract contract = recipientTask(2);
    String tenant = contract.tenant().value();
    String taskId = contract.taskId().value();
    // A reserves X the ledger's way, which also opens the task's accounts.
    assertThat(reserve(ledger, ready(contract, "run-a", 1_000), CARD_X))
        .isInstanceOf(Reserved.class);
    ResolvedAction raw = ready(contract, "run-b", 1_000);
    String y = ReservationPlanner.recipientDigest(raw, CARD_Y.orElseThrow()).value();
    String task = recipientAccount(contract, ReservationDimension.TASK);
    String root = recipientAccount(contract, ReservationDimension.ROOT_LINEAGE);
    String taskMoney =
        accountOf(tenant, ReservationDimension.TASK, taskId, QuantityUnit.MONEY_MINOR_UNITS);
    String rootMoney =
        accountOf(
            tenant, ReservationDimension.ROOT_LINEAGE, taskId, QuantityUnit.MONEY_MINOR_UNITS);

    // B1-D1, the V7 hole (minimal failing input): zero TASK and ROOT_LINEAGE recipient lines and
    // no ledger entry. V7 committed it; the effect then settled at 0 and a third recipient fitted.
    refusedTransaction(
        "ledger entry is written before its reservation lines",
        b -> {
          String r = rawReservation(b, raw);
          rawLine(b, r, task, ReservationDimension.TASK, QuantityUnit.RECIPIENTS, 0, 2);
          rawLine(b, r, root, ReservationDimension.ROOT_LINEAGE, QuantityUnit.RECIPIENTS, 0, 2);
        });
    // An orphan: no lines and no ledger entry.
    refusedTransaction("commits only with its ledger entry", b -> rawReservation(b, raw));
    // An entry naming Y, but no recipient lines.
    refusedTransaction(
        "counts its recipients on TASK", b -> rawLedger(b, rawReservation(b, raw), y));
    // Money covered and the TASK recipient counted, but no ROOT_LINEAGE recipient line.
    refusedTransaction(
        "counts its recipients on ROOT_LINEAGE",
        b -> {
          String r = rawReservation(b, raw);
          rawLedger(b, r, y);
          rawLine(b, r, task, ReservationDimension.TASK, QuantityUnit.RECIPIENTS, 1, 2);
          rawLine(
              b,
              r,
              taskMoney,
              ReservationDimension.TASK,
              QuantityUnit.MONEY_MINOR_UNITS,
              1_000,
              15_000);
          rawLine(
              b,
              r,
              rootMoney,
              ReservationDimension.ROOT_LINEAGE,
              QuantityUnit.MONEY_MINOR_UNITS,
              1_000,
              15_000);
        });
    // Recipient lines, but money lines that do not cover the entry's 10.00.
    refusedTransaction(
        "covers its amount on TASK",
        b -> {
          String r = rawReservation(b, raw);
          rawLedger(b, r, y);
          rawLine(b, r, task, ReservationDimension.TASK, QuantityUnit.RECIPIENTS, 1, 2);
          rawLine(b, r, root, ReservationDimension.ROOT_LINEAGE, QuantityUnit.RECIPIENTS, 1, 2);
          rawLine(
              b,
              r,
              taskMoney,
              ReservationDimension.TASK,
              QuantityUnit.MONEY_MINOR_UNITS,
              999,
              15_000);
          rawLine(
              b,
              r,
              rootMoney,
              ReservationDimension.ROOT_LINEAGE,
              QuantityUnit.MONEY_MINOR_UNITS,
              999,
              15_000);
        });
    // A money movement whose entry names no recipient (its zero recipient lines would count it
    // nowhere).
    refusedTransaction(
        "MONEY_MOVEMENT effect names its recipient",
        b -> rawLedger(b, rawReservation(b, raw), "refund.create", "MONEY_MOVEMENT", null, 1_000L));
    // Nothing was committed: only A's X is counted.
    assertThat(reservationState(raw)).isEqualTo("NONE");
    assertThat(reserved(task)).isEqualTo(1);
    assertThat(reserved(root)).isEqualTo(1);

    // The complete shape the ledger writes still commits by raw SQL.
    try (Connection b = db.connect(DbRole.BROKER, database)) {
      b.setAutoCommit(false);
      String r = rawReservation(b, raw);
      rawLedger(b, r, y);
      rawLine(b, r, task, ReservationDimension.TASK, QuantityUnit.RECIPIENTS, 1, 2);
      rawLine(b, r, root, ReservationDimension.ROOT_LINEAGE, QuantityUnit.RECIPIENTS, 1, 2);
      rawLine(
          b,
          r,
          taskMoney,
          ReservationDimension.TASK,
          QuantityUnit.MONEY_MINOR_UNITS,
          1_000,
          15_000);
      rawLine(
          b,
          r,
          rootMoney,
          ReservationDimension.ROOT_LINEAGE,
          QuantityUnit.MONEY_MINOR_UNITS,
          1_000,
          15_000);
      b.commit();
    }
    assertThat(reservationState(raw)).isEqualTo("HELD");
    assertThat(reserved(task)).isEqualTo(2);
    // Two recipients are now counted against a ceiling of two: a third is refused.
    assertThat(reserve(ledger, ready(contract, "run-c", 1_000), CARD_Z))
        .isEqualTo(new Denied(BudgetRejection.TASK_LIMIT_EXCEEDED));
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-01")
  @Tag("AT-BUD-05")
  void aLineChargesOnlyItsReservationsOwnTaskLineageAndRunAccounts() throws Exception {
    String tenant = tenant(moneyOnly(Map.of()), 100);
    TaskContract mine = task(tenant, ceilings(15_000, 100, 100, 2));
    TaskContract other = task(tenant, ceilings(15_000, 100, 100, 2));
    // Open both tasks' accounts, and another run's, the ledger's way.
    assertThat(reserve(ledger, ready(mine, "run-mine", 1_000), CARD_X))
        .isInstanceOf(Reserved.class);
    assertThat(reserve(ledger, ready(other, "run-other", 1_000), CARD_X))
        .isInstanceOf(Reserved.class);
    ResolvedAction raw = ready(mine, "run-mine", 1_000);
    String y = ReservationPlanner.recipientDigest(raw, CARD_Y.orElseThrow()).value();
    String otherTask = other.taskId().value();
    record Foreign(ReservationDimension dim, String account, QuantityUnit unit, long amount) {}
    List<Foreign> foreign =
        List.of(
            new Foreign(
                ReservationDimension.TASK,
                accountOf(tenant, ReservationDimension.TASK, otherTask, QuantityUnit.RECIPIENTS),
                QuantityUnit.RECIPIENTS,
                1),
            new Foreign(
                ReservationDimension.ROOT_LINEAGE,
                accountOf(
                    tenant, ReservationDimension.ROOT_LINEAGE, otherTask, QuantityUnit.RECIPIENTS),
                QuantityUnit.RECIPIENTS,
                1),
            new Foreign(
                ReservationDimension.TASK,
                accountOf(
                    tenant, ReservationDimension.TASK, otherTask, QuantityUnit.MONEY_MINOR_UNITS),
                QuantityUnit.MONEY_MINOR_UNITS,
                1_000),
            new Foreign(
                ReservationDimension.RUN,
                accountOf(tenant, ReservationDimension.RUN, "run-other", QuantityUnit.IN_FLIGHT),
                QuantityUnit.IN_FLIGHT,
                1));
    for (Foreign f : foreign) {
      refusedTransaction(
          "own " + f.dim().wire() + " account",
          b -> {
            String r = rawReservation(b, raw);
            rawLedger(b, r, y);
            rawLine(b, r, f.account(), f.dim(), f.unit(), f.amount(), 15_000);
          });
    }
    assertThat(reservationState(raw)).isEqualTo("NONE");
    noAccountOverItsLimit();
  }

  @Test
  @Tag("AT-BUD-05")
  void anEffectFreeReadStillReservesWithoutALedgerEntry() throws Exception {
    TaskContract contract = recipientTask(2);
    assertThat(reserve(ledger, ready(contract, "run-a", 1_000), CARD_X))
        .isInstanceOf(Reserved.class);
    String task = recipientAccount(contract, ReservationDimension.TASK);
    String root = recipientAccount(contract, ReservationDimension.ROOT_LINEAGE);
    // A read has no effect and no recipient: its lines need no ledger entry, and it commits.
    String read = readyRead(contract);
    try (Connection b = db.connect(DbRole.BROKER, database)) {
      b.setAutoCommit(false);
      String r = rawReservation(b, read, "run-r");
      rawLine(b, r, task, ReservationDimension.TASK, QuantityUnit.RECIPIENTS, 0, 2);
      rawLine(b, r, root, ReservationDimension.ROOT_LINEAGE, QuantityUnit.RECIPIENTS, 0, 2);
      b.commit();
    }
    assertThat(
            single(
                DbRole.MIGRATOR,
                "select count(*) from fuzegate.reservations where action_id = ?"
                    + " and state = 'HELD'",
                read))
        .isEqualTo(1);
    // A ledger entry written after lines is still refused (V7).
    String read2 = readyRead(contract);
    refusedTransaction(
        "the ledger entry is written before its reservation lines",
        b -> {
          String r = rawReservation(b, read2, "run-r2");
          rawLine(b, r, task, ReservationDimension.TASK, QuantityUnit.RECIPIENTS, 0, 2);
          rawLedger(b, r, "support.read", "DATA_EGRESS", DIGEST, null);
        });
    assertThat(reserved(task)).isEqualTo(1);
    noAccountOverItsLimit();
  }

  // ------------------------------------ Checkpoint B1: settlement lock ordering (deterministic)

  private static int backendPid(Connection c) throws SQLException {
    try (PreparedStatement s = c.prepareStatement("select pg_backend_pid()");
        ResultSet rows = s.executeQuery()) {
      rows.next();
      return rows.getInt(1);
    }
  }

  /**
   * Waits (bounded) until some backend is blocked on a lock held by {@code holderPid}. The proof is
   * the committed totals asserted afterwards, never the wait: this only orders the steps.
   */
  private void awaitBlockedBy(int holderPid, Future<?> blocked) throws Exception {
    Instant deadline = Instant.now().plusSeconds(60);
    while (Instant.now().isBefore(deadline)) {
      assertThat(blocked.isDone())
          .as("the concurrent settlement finished without waiting for the held confirmation")
          .isFalse();
      if (single(
              DbRole.MIGRATOR,
              "select count(*) from pg_locks where not granted"
                  + " and ? = any(pg_blocking_pids(pid))",
              holderPid)
          > 0) {
        return;
      }
      Thread.onSpinWait();
    }
    throw new AssertionError("the concurrent settlement never reached the held lock");
  }

  private long settled(ResolvedAction action, ReservationDimension dim, QuantityUnit unit)
      throws SQLException {
    return single(
        DbRole.MIGRATOR,
        "select coalesce(l.settled_amount, -1) from fuzegate.reservation_lines l"
            + " join fuzegate.reservations r on r.reservation_id = l.reservation_id"
            + " where r.action_id = ? and l.dimension = ? and l.unit = ?",
        action.actionId().value(),
        dim.wire(),
        unit.wire());
  }

  @Test
  @Tag("AT-BUD-02")
  @Tag("AT-BUD-04")
  void aSettlementMeasuresItsRecipientOnlyAfterAConcurrentConfirmationCommits() throws Exception {
    TaskContract contract = recipientTask(2);
    ResolvedAction first = ready(contract, "run-a", 1_000);
    ResolvedAction second = ready(contract, "run-b", 1_000);
    assertThat(reserve(ledger, first, CARD_X)).isInstanceOf(Reserved.class);
    assertThat(reserve(ledger, second, CARD_X)).isInstanceOf(Reserved.class);
    move(first, "INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED");
    move(second, "INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED");
    String task = recipientAccount(contract, ReservationDimension.TASK);
    ExecutorService pool = Executors.newSingleThreadExecutor();
    try (Connection holder = db.connect(DbRole.BROKER, database)) {
      holder.setAutoCommit(false);
      // The first settlement, as the ledger performs it, held open before commit: its accounts
      // are locked and X is CONFIRMED inside the uncommitted transaction.
      exec(
          holder,
          "select account_id from fuzegate.lock_budget_accounts(array(select account_id from"
              + " fuzegate.reservation_lines l join fuzegate.reservations r on r.reservation_id"
              + " = l.reservation_id where r.action_id = ?))",
          first.actionId().value());
      exec(
          holder,
          "update fuzegate.reservations set state = 'SETTLED' where action_id = ?",
          first.actionId().value());
      Future<JdbcBudgetLedger.Resolution> settling =
          pool.submit(
              () ->
                  secondWorker.settle(
                      second.actionId(), Optional.of(usd(1_000)), OptionalLong.of(1)));
      awaitBlockedBy(backendPid(holder), settling);
      holder.commit();
      assertThat(settling.get(60, java.util.concurrent.TimeUnit.SECONDS))
          .isEqualTo(new Applied(ReservationState.SETTLED));
    } finally {
      pool.shutdownNow();
    }
    // The second settlement waited on the account locks, then saw X confirmed: X counts once.
    assertThat(settled(second, ReservationDimension.TASK, QuantityUnit.RECIPIENTS)).isZero();
    assertThat(settled(second, ReservationDimension.ROOT_LINEAGE, QuantityUnit.RECIPIENTS))
        .isZero();
    assertThat(consumed(task)).isEqualTo(1);
    assertThat(confirmedRecipients(contract)).isEqualTo(1);
    noAccountOverItsLimit();
  }

  // ------------------------------------------ Checkpoint B1: reservation transition table

  /**
   * The reservation transitions ADR-0011 allows, restated independently of the trigger: HELD may
   * become HELD_UNKNOWN while the action is UNKNOWN or RECONCILED, SETTLED once it SUCCEEDED, and
   * RELEASED once it is DENIED, CANCELLED or FAILED_NO_EFFECT; HELD_UNKNOWN leaves only after
   * RECONCILED, to SETTLED on a success receipt and to RELEASED on a no-effect receipt without one.
   */
  private static boolean allowed(
      String from, String to, String action, boolean successReceipt, boolean noEffectReceipt) {
    return switch (from + ">" + to) {
      case "HELD>HELD_UNKNOWN" -> action.equals("UNKNOWN") || action.equals("RECONCILED");
      case "HELD>SETTLED" -> action.equals("SUCCEEDED");
      case "HELD>RELEASED" -> List.of("DENIED", "CANCELLED", "FAILED_NO_EFFECT").contains(action);
      case "HELD_UNKNOWN>SETTLED" -> action.equals("RECONCILED") && successReceipt;
      case "HELD_UNKNOWN>RELEASED" ->
          action.equals("RECONCILED") && noEffectReceipt && !successReceipt;
      default -> false;
    };
  }

  /** One row: the action path after RESERVED, then how the reservation and receipts end up. */
  private record TransitionCase(
      String name, List<String> path, boolean holdUnknown, String receipt, String terminal) {}

  @Test
  @Tag("AT-BUD-03")
  @Tag("AT-BUD-05")
  void reservationTransitionsFollowOnlyTheOutcomeTheirActionEstablished() throws Exception {
    List<TransitionCase> cases =
        List.of(
            new TransitionCase("reserved", List.of(), false, null, null),
            new TransitionCase("intent", List.of("INTENT_COMMITTED"), false, null, null),
            new TransitionCase(
                "dispatching", List.of("INTENT_COMMITTED", "DISPATCHING"), false, null, null),
            new TransitionCase(
                "succeeded",
                List.of("INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED"),
                false,
                null,
                null),
            new TransitionCase(
                "failed",
                List.of("INTENT_COMMITTED", "DISPATCHING", "FAILED_NO_EFFECT"),
                false,
                null,
                null),
            new TransitionCase(
                "unknown",
                List.of("INTENT_COMMITTED", "DISPATCHING", "UNKNOWN"),
                false,
                null,
                null),
            new TransitionCase(
                "cancel-requested",
                List.of("INTENT_COMMITTED", "DISPATCHING", "CANCEL_REQUESTED"),
                false,
                null,
                null),
            new TransitionCase("cancelled", List.of("CANCELLED"), false, null, null),
            new TransitionCase("denied", List.of("DENIED"), false, null, null),
            new TransitionCase(
                "reconciled-success-held",
                List.of("INTENT_COMMITTED", "DISPATCHING", "UNKNOWN"),
                false,
                "SUCCEEDED",
                null),
            new TransitionCase(
                "unknown-held-unknown",
                List.of("INTENT_COMMITTED", "DISPATCHING", "UNKNOWN"),
                true,
                null,
                null),
            new TransitionCase(
                "reconciled-success",
                List.of("INTENT_COMMITTED", "DISPATCHING", "UNKNOWN"),
                true,
                "SUCCEEDED",
                null),
            new TransitionCase(
                "reconciled-no-effect",
                List.of("INTENT_COMMITTED", "DISPATCHING", "UNKNOWN"),
                true,
                "FAILED_NO_EFFECT",
                null),
            new TransitionCase(
                "settled",
                List.of("INTENT_COMMITTED", "DISPATCHING", "SUCCEEDED"),
                false,
                null,
                "SETTLED"),
            new TransitionCase("released", List.of("CANCELLED"), false, null, "RELEASED"));
    TaskContract contract = task(tenant(moneyOnly(Map.of()), 100), ceilings(100_000, 100, 100, 2));
    List<String> mismatches = new ArrayList<>();
    int checked = 0;
    for (TransitionCase tc : cases) {
      ResolvedAction a = ready(contract, "run-" + tc.name(), 100);
      assertThat(reserve(ledger, a, Optional.of(new ExternalRef("pi-card-" + tc.name()))))
          .isInstanceOf(Reserved.class);
      String intentId = tc.path().contains("INTENT_COMMITTED") ? intent(a) : null;
      move(a, tc.path().toArray(String[]::new));
      if (tc.holdUnknown()) {
        assertThat(ledger.holdUnknown(a.actionId()))
            .isEqualTo(new Applied(ReservationState.HELD_UNKNOWN));
      }
      if (tc.receipt() != null) {
        reconcile(a, intentId, tc.receipt());
      }
      if ("SETTLED".equals(tc.terminal())) {
        assertThat(ledger.settle(a.actionId(), Optional.of(usd(100)), OptionalLong.of(1)))
            .isEqualTo(new Applied(ReservationState.SETTLED));
      } else if ("RELEASED".equals(tc.terminal())) {
        assertThat(ledger.release(a.actionId())).isEqualTo(new Applied(ReservationState.RELEASED));
      }
      String from = reservationState(a);
      String actionState;
      try (Connection c = db.connect(DbRole.MIGRATOR, database);
          PreparedStatement q =
              c.prepareStatement("select state from fuzegate.actions where action_id = ?")) {
        q.setString(1, a.actionId().value());
        try (ResultSet rows = q.executeQuery()) {
          rows.next();
          actionState = rows.getString(1);
        }
      }
      for (String to : List.of("HELD", "HELD_UNKNOWN", "SETTLED", "RELEASED")) {
        boolean expected =
            allowed(
                from,
                to,
                actionState,
                "SUCCEEDED".equals(tc.receipt()),
                "FAILED_NO_EFFECT".equals(tc.receipt()));
        boolean actual;
        try (Connection b = db.connect(DbRole.BROKER, database)) {
          b.setAutoCommit(false);
          try {
            exec(
                b,
                "update fuzegate.reservations set state = ? where action_id = ?",
                to,
                a.actionId().value());
            actual = true;
          } catch (SQLException e) {
            assertThat(e.getSQLState())
                .as("%s %s->%s", tc.name(), from, to)
                .isEqualTo(CHECK_VIOLATION);
            actual = false;
          }
          b.rollback();
        }
        checked++;
        if (actual != expected) {
          mismatches.add(
              tc.name()
                  + ": "
                  + from
                  + "->"
                  + to
                  + " with action "
                  + actionState
                  + " expected "
                  + expected
                  + " but was "
                  + actual);
        }
      }
    }
    assertThat(checked).isEqualTo(cases.size() * 4);
    assertThat(mismatches).isEmpty();
    noAccountOverItsLimit();
  }

  @Test
  void operatorsReadBudgetStateThroughViewsOnly() throws Exception {
    String tenant = tenant();
    TaskContract contract = task(tenant, ceilings(15_000, 10, 2, 2));
    assertThat(reserve(ready(contract, "run-1", 2_500))).isInstanceOf(Reserved.class);
    List<BudgetStatusReader.AccountStatus> accounts =
        new BudgetStatusReader(dataSource(DbRole.SUPERVISOR)).accounts(new TenantId(tenant));
    assertThat(accounts)
        .filteredOn(s -> s.accountId().equals(taskMoney(contract)))
        .singleElement()
        .satisfies(
            s -> {
              assertThat(s.limit()).isEqualTo(15_000);
              assertThat(s.reserved()).isEqualTo(2_500);
              assertThat(s.available()).isEqualTo(12_500);
            });
    rejected(INSUFFICIENT_PRIVILEGE, DbRole.SUPERVISOR, "select 1 from fuzegate.budget_accounts");
    rejected(
        INSUFFICIENT_PRIVILEGE,
        DbRole.SUPERVISOR,
        "update fuzegate.budget_account_status set reserved_amount = 0");
    rejected(
        INSUFFICIENT_PRIVILEGE, DbRole.EXECUTOR, "select 1 from fuzegate.budget_account_status");
  }

  @Test
  @Tag("FS-03")
  void anUnreachableLedgerAdmitsNoNewCostlyWork() throws Exception {
    String tenant = tenant();
    TaskContract contract = task(tenant, ceilings(15_000, 10, 2, 2));
    ResolvedAction a = ready(contract, "run-1", 1_000);
    JdbcBudgetLedger unreachable =
        new JdbcBudgetLedger(
            new DriverManagerDataSource(
                db.jdbcUrl(database), DbRole.BROKER.roleName(), "not-the-password"));
    assertThat(reserve(unreachable, a)).isEqualTo(new Denied(BudgetRejection.BUDGET_UNAVAILABLE));
    assertThat(reservationState(a)).isEqualTo("NONE");
  }
}
