package dev.fuzegate.broker.budget;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.budget.JdbcBudgetLedger.Denied;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.ReservationRequest;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.ReserveOutcome;
import dev.fuzegate.broker.budget.JdbcBudgetLedger.Reserved;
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
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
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
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.AbstractDataSource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * LUW-P2 repair verification A (broker side of {@code AT-P2-07b}). The SQL test shows the claim
 * writer's two-second lock wait raising SQLSTATE 55P03; these tests show what the broker does with
 * it, through the real {@link JdbcBudgetLedger} against real PostgreSQL:
 *
 * <ul>
 *   <li>a claim-lock wait is retried within the reservation's bounded three attempts, then denied
 *       {@code BUDGET_UNAVAILABLE}, with the whole transaction rolled back, and the same request
 *       reserves normally once the contention is gone;
 *   <li>an unrelated SQL error (here a 55P03 from another statement, which carries no claim
 *       message) is not retried under the claim-specific rule.
 * </ul>
 *
 * <p>The claim wait is created without touching any shared budget account: the blocking transaction
 * only updates the claim rows of an earlier reservation (the shape of a settlement in progress), so
 * the waiting backend can only be waiting for that transaction, and the test verifies, through
 * {@code pg_locks}, that it is. Attempts are counted at the data source (one connection per
 * attempt); waits are bounded; nothing is ordered by sleeping.
 */
@Tag("LUW-P2")
class RefundClaimLockRetryIT {

  private static final String DIGEST = SampleContracts.ZERO_DIGEST.value();
  private static final Optional<ExternalRef> CARD = Optional.of(new ExternalRef("pi-card-A-0001"));
  private static final String PRINCIPAL = "user-support-lead-01";
  private static final String WORKLOAD = "wl-support-a";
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
  private final String database = db.migratedDatabase("fuzegate_claim_retry");

  private DataSource dataSource(DbRole role) {
    return new DriverManagerDataSource(db.jdbcUrl(database), role.roleName(), db.password(role));
  }

  /**
   * A data source that counts the connections handed out (the ledger takes exactly one per attempt)
   * and may run one session statement on each new connection before the ledger uses it.
   */
  private static final class CountingDataSource extends AbstractDataSource {
    private final DataSource delegate;
    private final String sessionStatement;
    final AtomicInteger connections = new AtomicInteger();

    CountingDataSource(DataSource delegate, String sessionStatement) {
      this.delegate = delegate;
      this.sessionStatement = sessionStatement;
    }

    @Override
    public Connection getConnection() throws SQLException {
      connections.incrementAndGet();
      Connection c = delegate.getConnection();
      if (sessionStatement != null) {
        try (Statement s = c.createStatement()) {
          s.execute(sessionStatement);
        }
      }
      return c;
    }

    @Override
    public Connection getConnection(String username, String password) {
      throw new UnsupportedOperationException();
    }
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

  private long single(String sql, Object... args) throws SQLException {
    try (Connection c = db.connect(DbRole.MIGRATOR, database);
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

  private String text(String sql, Object... args) throws SQLException {
    try (Connection c = db.connect(DbRole.MIGRATOR, database);
        PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (ResultSet rows = s.executeQuery()) {
        assertThat(rows.next()).as(sql).isTrue();
        return rows.getString(1);
      }
    }
  }

  /** A fresh synthetic tenant with the pilot policies, every concurrency and count limit lifted. */
  private String tenant() throws SQLException {
    String tenant = "tenant-claim-" + UUID.randomUUID().toString().substring(0, 8);
    Map<String, Long> overrides = new java.util.HashMap<>();
    for (String dim : List.of("TENANT", "USER", "RUN", "TOOL", "DESTINATION")) {
      overrides.put(dim + "/IN_FLIGHT", 1_000L);
    }
    for (String dim : List.of("TASK", "ROOT_LINEAGE")) {
      for (String unit : List.of("EFFECTS", "IRREVERSIBLE_EFFECTS", "RECORDS", "RECIPIENTS")) {
        overrides.put(dim + "/" + unit, 1_000L);
      }
    }
    overrides.put("TENANT/EFFECTS", 1_000L);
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
        5);
    return tenant;
  }

  private TaskContract task(String tenant) throws SQLException {
    TaskId id = new TaskId("task-claim-" + UUID.randomUUID());
    TaskContract c = SampleContracts.taskContract();
    Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
    TaskContract contract =
        new TaskContract(
            id,
            1,
            new TenantId(tenant),
            c.initiatingPrincipal(),
            c.workloads(),
            new TaskLineage(Optional.empty(), id),
            c.environment(),
            c.objective(),
            c.allowedOperations(),
            c.prohibitedOperations(),
            c.resources(),
            c.destinations(),
            ceilings(15_000, 10, 10, 2),
            c.approvalObligations(),
            new ValidityWindow(now.minus(Duration.ofHours(1)), now.plus(Duration.ofDays(1))),
            c.completionConditions(),
            c.provenance());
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
    owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        tenant,
        id.value());
    event(id, tenant, null, "DRAFT", 1, now.minusSeconds(61));
    owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    event(id, tenant, "DRAFT", "ACTIVE", 2, now.minusSeconds(60));
    return contract;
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

  /** A READY refund action of {@code contract} naming the given order and payment. */
  private ResolvedAction ready(
      TaskContract contract, String run, long minor, String order, String payment)
      throws SQLException {
    String tenant = contract.tenant().value();
    String actionId = "act-claim-" + UUID.randomUUID();
    String callerKey = "idem-" + UUID.randomUUID();
    ResolvedAction action =
        new ResolvedAction(
            new ActionId(actionId),
            new RequestId("req-" + UUID.randomUUID()),
            new IdempotencyKey(callerKey),
            SampleContracts.ZERO_DIGEST,
            new ActionIdentity(
                new TenantId(tenant),
                new PrincipalId(PRINCIPAL),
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
          PRINCIPAL,
          WORKLOAD,
          callerKey,
          DIGEST,
          actionId,
          downstream);
      exec(
          c,
          "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = ?,"
              + " contract_digest = ?, lifecycle_generation = 2 where action_id = ?",
          action.actionDigest().value(),
          contract.taskId().value(),
          contract.contractVersion(),
          contract.contractDigest().value(),
          actionId);
    }
    for (String state : List.of("VALIDATED", "READY")) {
      owner(
          "update fuzegate.actions set state = ?, state_version = state_version + 1"
              + " where action_id = ?",
          state,
          actionId);
    }
    return action;
  }

  private static ReserveOutcome reserve(JdbcBudgetLedger ledger, ResolvedAction action) {
    return ledger.reserve(new ReservationRequest(action, SUPPORT, COST, CARD));
  }

  private long rows(String table, ResolvedAction action) throws SQLException {
    return single(
        "select count(*) from fuzegate." + table + " where action_id = ?",
        action.actionId().value());
  }

  /** Every budget account of the tenant with its balances, in a stable order. */
  private List<String> accounts(String tenant) throws SQLException {
    List<String> out = new ArrayList<>();
    try (Connection c = db.connect(DbRole.MIGRATOR, database);
        PreparedStatement s =
            c.prepareStatement(
                "select account_id || ' reserved=' || reserved_amount || ' consumed='"
                    + " || consumed_amount from fuzegate.budget_accounts"
                    + " where account_id like ? order by account_id")) {
      s.setString(1, tenant + "|%");
      try (ResultSet rows = s.executeQuery()) {
        while (rows.next()) {
          out.add(rows.getString(1));
        }
      }
    }
    return out;
  }

  /**
   * The number of broker backends currently waiting for the transaction {@code xid} (an ungranted
   * transaction-id lock). {@code pg_locks} is readable by every role.
   */
  private long brokerWaitersFor(Connection monitor, String xid) throws SQLException {
    try (PreparedStatement s =
        monitor.prepareStatement(
            "select count(*) from pg_locks l join pg_stat_activity a on a.pid = l.pid"
                + " where l.locktype = 'transactionid' and not l.granted"
                + " and l.transactionid::text = ? and a.usename = ?")) {
      s.setString(1, xid);
      s.setString(2, DbRole.BROKER.roleName());
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        return rows.getLong(1);
      }
    }
  }

  // ------------------------------------------------------------------------------ the tests

  /**
   * AT-P2-07c: a claim lock wait that outlasts the writer's two seconds is retried only within the
   * reservation's bounded three attempts, then the reservation is denied {@code BUDGET_UNAVAILABLE}
   * with nothing left behind (no reservation, claim, ledger entry or budget movement, and the
   * action still READY). The contention is a deliberately uncommitted update of an earlier
   * reservation's claim rows (it holds no budget account lock), and the test confirms through
   * {@code pg_locks} that the broker backend is waiting for exactly that transaction. The
   * artificial update is then ROLLED BACK, never committed: the earlier reservation is still HELD
   * and owns both active claims, and is then cancelled through the real ledger lifecycle, which
   * resolves its reservation and releases its claims together. Only then does the same request
   * reserve, in one attempt, and own its two claims. No state with an unresolved reservation whose
   * claims were released by hand is ever committed.
   */
  @Test
  @Tag("AT-P2-07c")
  @Tag("AT-BUD-01")
  void aClaimLockWaitIsRetriedWithinBoundedAttemptsThenDeniedWithNothingLeftBehind()
      throws Exception {
    String tenant = tenant();
    TaskContract contract = task(tenant);
    String order = "order-claim-" + UUID.randomUUID().toString().substring(0, 12);
    String payment = "pay-claim-" + UUID.randomUUID().toString().substring(0, 12);
    CountingDataSource counting = new CountingDataSource(dataSource(DbRole.BROKER), null);
    JdbcBudgetLedger ledger = new JdbcBudgetLedger(counting);

    ResolvedAction earlier = ready(contract, "run-1", 1_000, order, payment);
    assertThat(reserve(ledger, earlier)).isInstanceOf(Reserved.class);
    assertThat(
            single(
                "select count(*) from fuzegate.refund_target_claims where action_id = ?"
                    + " and released_at is null",
                earlier.actionId().value()))
        .isEqualTo(2);
    ResolvedAction later = ready(contract, "run-2", 1_500, order, payment);
    long versionBefore =
        single(
            "select state_version from fuzegate.actions where action_id = ?",
            later.actionId().value());
    List<String> accountsBefore = accounts(tenant);
    int connectionsBefore = counting.connections.get();

    ExecutorService pool = Executors.newSingleThreadExecutor();
    try (Connection blocker = db.connect(DbRole.MIGRATOR, database);
        Connection monitor = db.connect(DbRole.MIGRATOR, database)) {
      blocker.setAutoCommit(false);
      // A release of the earlier reservation's claims that has not committed: the claim writer's
      // insert for the same keys must wait for this transaction (and nothing else).
      try (PreparedStatement release =
          blocker.prepareStatement(
              "update fuzegate.refund_target_claims set released_at = now(),"
                  + " release_reason = 'RELEASED' where action_id = ?")) {
        release.setString(1, earlier.actionId().value());
        assertThat(release.executeUpdate()).isEqualTo(2);
      }
      String xid;
      try (Statement s = blocker.createStatement();
          ResultSet r = s.executeQuery("select pg_current_xact_id()::xid::text")) {
        r.next();
        xid = r.getString(1);
      }

      Instant started = Instant.now();
      Future<ReserveOutcome> waiting = pool.submit(() -> reserve(ledger, later));

      // Observable coordination: wait (bounded) until a broker backend is blocked on the blocker.
      Instant deadline = Instant.now().plusSeconds(30);
      long waiters = 0;
      while (waiters == 0 && Instant.now().isBefore(deadline) && !waiting.isDone()) {
        waiters = brokerWaitersFor(monitor, xid);
        if (waiters == 0) {
          Thread.sleep(25);
        }
      }
      assertThat(waiters)
          .as("the broker's reservation is waiting for the uncommitted claim release")
          .isEqualTo(1);

      ReserveOutcome outcome = waiting.get(60, TimeUnit.SECONDS);
      Duration elapsed = Duration.between(started, Instant.now());

      assertThat(outcome).isEqualTo(new Denied(BudgetRejection.BUDGET_UNAVAILABLE));
      assertThat(counting.connections.get() - connectionsBefore)
          .as("exactly the three bounded attempts, no more")
          .isEqualTo(3)
          .isEqualTo(JdbcBudgetLedger.MAX_ATTEMPTS);
      assertThat(elapsed)
          .as("three claim waits of about two seconds each, and bounded")
          .isBetween(Duration.ofSeconds(5), Duration.ofSeconds(45));

      // The whole transaction was rolled back, every attempt.
      assertThat(rows("reservations", later)).as("no reservation").isZero();
      assertThat(rows("refund_target_claims", later)).as("no claim").isZero();
      assertThat(rows("side_effect_ledger", later)).as("no ledger entry").isZero();
      assertThat(accounts(tenant)).as("no budget moved").isEqualTo(accountsBefore);
      assertThat(
              text(
                  "select state from fuzegate.actions where action_id = ?",
                  later.actionId().value()))
          .isEqualTo("READY");
      assertThat(
              single(
                  "select state_version from fuzegate.actions where action_id = ?",
                  later.actionId().value()))
          .as("the action row was never advanced")
          .isEqualTo(versionBefore);
      // The earlier reservation's claims are unchanged for everyone else (uncommitted release).
      assertThat(
              single(
                  "select count(*) from fuzegate.refund_target_claims where action_id = ?"
                      + " and released_at is null",
                  earlier.actionId().value()))
          .isEqualTo(2);

      // The artificial update is rolled back: nothing it did survives, and the earlier reservation
      // is still unresolved and still owns both claims.
      blocker.rollback();
      assertThat(
              text(
                  "select state from fuzegate.reservations where action_id = ?",
                  earlier.actionId().value()))
          .isEqualTo("HELD");
      assertThat(
              single(
                  "select count(*) from fuzegate.refund_target_claims where action_id = ?"
                      + " and released_at is null",
                  earlier.actionId().value()))
          .as("the earlier reservation still owns both active claims")
          .isEqualTo(2);
      // Contention is removed the legitimate way: the earlier pre-intent reservation is cancelled
      // through the real lifecycle, which resolves the reservation and releases its claims
      // together.
      assertThat(ledger.cancelBeforeIntent(earlier.actionId(), false))
          .isInstanceOf(JdbcBudgetLedger.Applied.class);
      assertThat(
              text(
                  "select state from fuzegate.reservations where action_id = ?",
                  earlier.actionId().value()))
          .isEqualTo("RELEASED");
      assertThat(
              single(
                  "select count(*) from fuzegate.refund_target_claims where action_id = ?"
                      + " and released_at is not null and release_reason = 'RELEASED'",
                  earlier.actionId().value()))
          .as("both claims were released with the reservation")
          .isEqualTo(2);
      assertThat(
              single(
                  "select count(*) from fuzegate.refund_target_claims where action_id = ?"
                      + " and released_at is null",
                  earlier.actionId().value()))
          .isZero();
      int attemptsBeforeRetry = counting.connections.get();
      assertThat(reserve(ledger, later)).isInstanceOf(Reserved.class);
      assertThat(counting.connections.get() - attemptsBeforeRetry)
          .as("a single attempt once nothing contends")
          .isEqualTo(1);
    } finally {
      pool.shutdownNow();
    }
    assertThat(
            single(
                "select count(*) from fuzegate.refund_target_claims where action_id = ?"
                    + " and released_at is null",
                later.actionId().value()))
        .as("the retried request owns its two claims")
        .isEqualTo(2);
    assertThat(
            text(
                "select state from fuzegate.reservations where action_id = ?",
                later.actionId().value()))
        .isEqualTo("HELD");
  }

  /**
   * AT-P2-07d: the retry rule is specific to the claim writer's own lock wait. A lock timeout from
   * any other statement (SQLSTATE 55P03 without the claim message: here the reservation's first
   * statement, which locks the action row, with a 300 ms session {@code lock_timeout}) is not
   * retried: one attempt, denied {@code BUDGET_UNAVAILABLE}, nothing left behind. With the
   * contention removed the same request reserves, so the denial was the lock and nothing else.
   */
  @Test
  @Tag("AT-P2-07d")
  @Tag("AT-BUD-01")
  void anUnrelatedLockTimeoutIsNotRetriedUnderTheClaimSpecificRule() throws Exception {
    String tenant = tenant();
    TaskContract contract = task(tenant);
    String suffix = UUID.randomUUID().toString().substring(0, 12);
    CountingDataSource counting =
        new CountingDataSource(dataSource(DbRole.BROKER), "set lock_timeout = '300ms'");
    JdbcBudgetLedger ledger = new JdbcBudgetLedger(counting);
    ResolvedAction action = ready(contract, "run-1", 1_000, "order-" + suffix, "pay-" + suffix);
    List<String> accountsBefore = accounts(tenant);

    try (Connection blocker = db.connect(DbRole.MIGRATOR, database)) {
      blocker.setAutoCommit(false);
      try (PreparedStatement lock =
          blocker.prepareStatement(
              "select action_id from fuzegate.actions where action_id = ? for update")) {
        lock.setString(1, action.actionId().value());
        try (ResultSet r = lock.executeQuery()) {
          assertThat(r.next()).as("the action row is locked by the blocker").isTrue();
        }
      }
      Instant started = Instant.now();
      ReserveOutcome outcome = reserve(ledger, action);
      Duration elapsed = Duration.between(started, Instant.now());

      assertThat(outcome).isEqualTo(new Denied(BudgetRejection.BUDGET_UNAVAILABLE));
      assertThat(counting.connections.get())
          .as("one attempt only: an unrelated lock timeout is not retried")
          .isEqualTo(1);
      assertThat(elapsed).isLessThan(Duration.ofSeconds(30));
      assertThat(rows("reservations", action)).isZero();
      assertThat(rows("refund_target_claims", action)).isZero();
      assertThat(rows("side_effect_ledger", action)).isZero();
      assertThat(accounts(tenant)).isEqualTo(accountsBefore);
      blocker.rollback();
    }
    assertThat(reserve(ledger, action)).as("nothing else was wrong").isInstanceOf(Reserved.class);
    assertThat(counting.connections.get()).isEqualTo(2);
  }
}
