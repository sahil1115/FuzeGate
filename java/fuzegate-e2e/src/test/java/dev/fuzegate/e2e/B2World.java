package dev.fuzegate.e2e;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.budget.BudgetPolicy;
import dev.fuzegate.domain.budget.PilotBudget;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import dev.fuzegate.testing.evidence.EvidenceArchive;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import javax.sql.DataSource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * TEST-ONLY scenario fixture for Checkpoint B2: its own freshly migrated FuzeGate database (so
 * budget limits are exactly the scenario's), trusted task records written by the owning role, and
 * synthetic orders in the synthetic provider's own database. The provider itself (and its audit
 * API) is the shared one from {@link Pipeline}. Trusted records stand in for the broker's Phase 10
 * transaction, which does not exist yet; the ledger, idempotency store, resolver, adapter and
 * policy runtime are the production components.
 */
final class B2World {

  static final String TENANT = SampleContracts.TENANT.value();
  static final String CUSTOMER_A = "cust-A";

  /**
   * Root of this module's test evidence. Each world writes into its own fresh attempt directory,
   * {@code <campaign>/<invocation>/<world>/attempt-<n>/} (see {@link EvidenceArchive}).
   */
  static final Path EVIDENCE = Path.of("target", "b2-evidence");

  final Pipeline p = Pipeline.shared();
  final String name;
  final String database;
  private EvidenceArchive archive;

  /**
   * A scenario database with the pilot budget for tenant-acme, where {@code overrides} (keys
   * "DIMENSION/UNIT") replace pilot limits so that only the dimension under test binds.
   */
  B2World(String name, Map<String, Long> overrides) throws SQLException {
    this.name = name;
    this.database = p.db.migratedDatabase("fuzegate_b2_" + name);
    for (BudgetPolicy policy : PilotBudget.policies("USD")) {
      String key = policy.dimension().name() + "/" + policy.unit().name();
      owner(
          "insert into fuzegate.budget_policies (tenant_id, dimension, unit, currency, period,"
              + " limit_amount) values (?, ?, ?, ?, ?, ?)",
          TENANT,
          policy.dimension().wire(),
          policy.unit().wire(),
          policy.currencyColumn(),
          policy.period().name(),
          overrides.getOrDefault(key, policy.limit()));
    }
    owner(
        "insert into fuzegate.budget_settings (tenant_id, reservation_ttl_seconds,"
            + " max_consecutive_no_progress) values (?, 300, 100)",
        TENANT);
  }

  /**
   * TEST-ONLY (LUW-P2 R2): adopts a database made by {@code PostgresFixture.databaseAtVersion}, so
   * the same trusted fixtures can build state at an older schema before a real upgrade. No budget
   * policy is written; the caller writes only what that schema needs.
   */
  B2World(String name, String existingDatabase) {
    this.name = name;
    this.database = existingDatabase;
  }

  /** Lifts every company limit except those named, so a scenario isolates one dimension. */
  static Map<String, Long> onlyBinding(Map<String, Long> binding) {
    Map<String, Long> m = new LinkedHashMap<>(binding);
    for (BudgetPolicy policy : PilotBudget.policies("USD")) {
      String key = policy.dimension().name() + "/" + policy.unit().name();
      m.putIfAbsent(key, policy.unit().name().equals("MONEY_MINOR_UNITS") ? 1_000_000L : 1_000L);
    }
    return m;
  }

  DataSource dataSource(DbRole role) {
    return new DriverManagerDataSource(
        p.db.jdbcUrl(database), role.roleName(), p.db.password(role));
  }

  Connection connect(DbRole role) throws SQLException {
    return p.db.connect(role, database);
  }

  static void exec(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      s.execute();
    }
  }

  void owner(String sql, Object... args) throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR)) {
      exec(c, sql, args);
    }
  }

  List<Map<String, Object>> query(String sql, Object... args) throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR);
        PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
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

  long single(String sql, Object... args) throws SQLException {
    return ((Number) query(sql, args).get(0).values().iterator().next()).longValue();
  }

  // ----------------------------------------------------------------------------- provider data

  /** New synthetic orders of customer A in the provider's own database (distinct payments). */
  List<String> orders(int count, long totalMinor) throws SQLException {
    return orders(count, totalMinor, CUSTOMER_A);
  }

  /** New synthetic orders of {@code customer} (keeps a scenario's data apart from customer A's). */
  List<String> orders(int count, long totalMinor, String customer) throws SQLException {
    List<String> ids = new ArrayList<>();
    try (Connection c =
        java.sql.DriverManager.getConnection(
            p.db.jdbcUrl(PostgresFixture.PROVIDER_DATABASE),
            PostgresFixture.PROVIDER_ROLE,
            p.db.providerPassword())) {
      exec(
          c,
          "insert into provider.customers (tenant_id, customer_id, display_name)"
              + " values (?, ?, 'Synthetic customer') on conflict do nothing",
          TENANT,
          customer);
      for (int i = 0; i < count; i++) {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String order = "order-b2-" + suffix;
        exec(
            c,
            "insert into provider.orders (tenant_id, order_id, customer_id, status, items,"
                + " currency, total_minor, payment_id, payment_instrument) values (?, ?, ?,"
                + " 'DELIVERED', ARRAY['B2 synthetic item'], 'USD', ?, ?, ?)",
            TENANT,
            order,
            customer,
            totalMinor,
            "pay-b2-" + suffix,
            "pi-card-b2-" + suffix);
        ids.add(order);
      }
    }
    return ids;
  }

  /** The provider's own refund rows for these orders (the independent effect record). */
  List<Map<String, Object>> providerRefunds(List<String> orders) {
    return p.providerRefunds().stream().filter(r -> orders.contains(r.get("order_id"))).toList();
  }

  long providerRefundTotal(List<String> orders) {
    return providerRefunds(orders).stream()
        .mapToLong(r -> ((Number) r.get("amount_minor")).longValue())
        .sum();
  }

  /** Provider access-log entries for a resource, as the provider recorded them. */
  List<Map<String, Object>> providerLog(String resource) {
    return p.providerLog().stream().filter(e -> resource.equals(e.get("resource_id"))).toList();
  }

  // -------------------------------------------------------------------------------- tasks

  /** A task contract of customer A over {@code orders}, bound to no particular run. */
  static TaskContract contract(
      TaskId id, long version, List<String> orders, TaskCeilings ceilings) {
    TaskContract c = SampleContracts.taskContract();
    List<ResourceScope> resources = new ArrayList<>();
    resources.add(ResourceScope.exact(ResourceKind.CUSTOMER, CUSTOMER_A));
    resources.add(ResourceScope.exact(ResourceKind.ORDER, "order-A-1"));
    orders.forEach(o -> resources.add(ResourceScope.exact(ResourceKind.ORDER, o)));
    Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
    return new TaskContract(
        id,
        version,
        c.tenant(),
        c.initiatingPrincipal(),
        List.of(new WorkloadBinding(SampleContracts.WORKLOAD, Optional.empty())),
        new TaskLineage(Optional.empty(), id),
        c.environment(),
        c.objective(),
        c.allowedOperations(),
        c.prohibitedOperations(),
        resources,
        c.destinations(),
        ceilings,
        c.approvalObligations(),
        new ValidityWindow(now.minus(Duration.ofHours(1)), now.plus(Duration.ofDays(1))),
        c.completionConditions(),
        c.provenance());
  }

  static TaskCeilings ceilings(long totalMinor, long singleMinor, long effects, long recipients) {
    return new TaskCeilings(
        Optional.of(new Money(totalMinor, "USD")),
        Optional.of(new Money(singleMinor, "USD")),
        effects,
        effects,
        recipients,
        effects,
        2,
        3_600);
  }

  /** An ACTIVE task (generation 2), written as trusted records. */
  TaskContract task(List<String> orders, TaskCeilings ceilings) throws SQLException {
    TaskId id = new TaskId("task-b2-" + UUID.randomUUID());
    TaskContract contract = contract(id, 1, orders, ceilings);
    version(contract);
    owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        TENANT,
        id.value());
    Instant at = Instant.now().minusSeconds(60);
    event(id, null, "DRAFT", 1, at.minusSeconds(1));
    owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    event(id, "DRAFT", "ACTIVE", 2, at);
    return contract;
  }

  /**
   * A trusted amendment: version {@code previous + 1} of the same task with the same ceilings, now
   * current at a new generation. Allowances must not reset (TINV-08).
   */
  TaskContract amend(TaskContract previous, long newGeneration) throws SQLException {
    List<String> orders =
        previous.resources().stream()
            .filter(r -> r.kind() == ResourceKind.ORDER && r.resourceId().isPresent())
            .map(r -> r.resourceId().get().value())
            .filter(o -> !o.equals("order-A-1"))
            .toList();
    TaskContract next =
        contract(previous.taskId(), previous.contractVersion() + 1, orders, previous.ceilings());
    version(next);
    owner(
        "update fuzegate.tasks set current_contract_version = ?, lifecycle_generation = ?"
            + " where task_id = ?",
        next.contractVersion(),
        newGeneration,
        next.taskId().value());
    return next;
  }

  long generation(TaskContract task) throws SQLException {
    return single(
        "select lifecycle_generation from fuzegate.tasks where task_id = ?", task.taskId().value());
  }

  private void version(TaskContract contract) throws SQLException {
    owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, ?, ?, ?, ?, 'SANDBOX', ?)",
        contract.taskId().value(),
        contract.contractVersion(),
        TENANT,
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(contract.toJson()));
  }

  private void event(TaskId task, String from, String to, long gen, Instant at)
      throws SQLException {
    owner(
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, 1, ?, ?, ?, ?, 'TRUSTED_WORKFLOW', 'wf-b2', 'B2', ?,"
            + " '\\x7b7d'::bytea)",
        "evt-" + UUID.randomUUID(),
        TENANT,
        task.value(),
        from,
        to,
        gen - 1,
        gen,
        Timestamp.from(at));
  }

  // ------------------------------------------------------------------------------ ledger view

  long accountSum(TaskContract task, String unit, String column) throws SQLException {
    return single(
        "select coalesce(sum("
            + column
            + "), 0) from fuzegate.budget_accounts"
            + " where dimension = 'TASK' and dim_key = ? and unit = ?",
        task.taskId().value(),
        unit);
  }

  /** No account anywhere holds more than its limit (the database CHECK, re-read). */
  long accountsOverLimit() throws SQLException {
    return single(
        "select count(*) from fuzegate.budget_accounts"
            + " where reserved_amount + consumed_amount > limit_amount");
  }

  // ------------------------------------------------------------------------------ policy

  /** A fresh directory holding the author- and reviewer-signed pilot baselines. */
  Path baselineBundles() throws IOException {
    Map<String, byte[]> files = new LinkedHashMap<>();
    for (dev.fuzegate.policy.bundle.PolicyBundle bundle : PolicyFiles.baselines()) {
      files.put(bundle.bundleId() + ".json", p.policy.reviewed(bundle).toBytes());
    }
    return p.policy.directory("b2-" + name + "-" + UUID.randomUUID(), files);
  }

  /**
   * A broker policy runtime (its own out-of-process Cedar evaluator pool) over {@code bundles},
   * recording activations in this scenario's database, as a second broker replica would.
   */
  dev.fuzegate.broker.policy.PolicyRuntime policyRuntime(Path bundles, Path trustFile) {
    return new dev.fuzegate.broker.policy.PolicyRuntime(
        new dev.fuzegate.broker.policy.BrokerPolicyProperties(
            trustFile.toString(),
            bundles.toString(),
            Duration.ZERO,
            Duration.ofHours(1),
            2,
            Duration.ofSeconds(5),
            null,
            null,
            50,
            100),
        new dev.fuzegate.broker.policy.JdbcActivationLedger(
            new org.springframework.jdbc.core.JdbcTemplate(dataSource(DbRole.BROKER))),
        java.time.Clock.systemUTC());
  }

  dev.fuzegate.broker.policy.PolicyRuntime policyRuntime(Path bundles) {
    return policyRuntime(bundles, p.policy.trustFile);
  }

  /** Back-dates every reservation of the task past its TTL (owner, triggers off for one update). */
  void expireReservations(TaskContract task) throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR)) {
      exec(c, "alter table fuzegate.reservations disable trigger user");
      try {
        exec(
            c,
            "update fuzegate.reservations set expires_at = now() - interval '1 minute'"
                + " where task_id = ?",
            task.taskId().value());
      } finally {
        exec(c, "alter table fuzegate.reservations enable trigger user");
      }
    }
  }

  String reservationState(String actionId) throws SQLException {
    List<Map<String, Object>> rows =
        query("select state from fuzegate.reservations where action_id = ?", actionId);
    return rows.isEmpty() ? "NONE" : (String) rows.get(0).get("state");
  }

  // -------------------------------------------------------------------------------- evidence

  /**
   * Writes the scenario's evidence (which operation won each race, fault schedules) as {@code
   * <scenario>.json} in this world's own attempt directory. Files are created new: writing the same
   * scenario twice fails instead of replacing earlier bytes. The attempt is sealed with the test's
   * outcome when the test ends.
   */
  synchronized void evidence(String scenario, Map<String, Object> content) {
    try {
      if (archive == null) {
        archive = EvidenceArchive.openFromSystemProperties(EVIDENCE, name);
      }
      String json =
          tools.jackson.databind.json.JsonMapper.builder()
              .build()
              .writerWithDefaultPrettyPrinter()
              .writeValueAsString(content);
      archive.write(scenario + ".json", json.getBytes(StandardCharsets.UTF_8));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** This world's attempt directory, once evidence has been written (for evidence consumers). */
  synchronized Optional<Path> evidenceDirectory() {
    return Optional.ofNullable(archive).map(EvidenceArchive::directory);
  }
}
