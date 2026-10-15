package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.ApprovalView;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.control.console.ConsoleReads;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.human.MfaAssurance;
import dev.fuzegate.control.human.VerifiedHuman;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.domain.approval.Amounts;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.approval.ApprovalRules;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.testing.DbRole;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

/**
 * LUW-P1 (design {@code docs/test-reports/luw-p1-unresolved-refund-notice-design.md} §3, §16): the
 * console approval read's ADVISORY notice of other unresolved refunds for the same tenant,
 * destination and order or payment. It is read by the real console read ({@link ConsoleReads}) over
 * the control role's real connection against real PostgreSQL, with refunds made by the broker's
 * real transaction (and a dropped provider response for UNKNOWN). Candidates the broker cannot
 * produce (order-only or payment-only matches, another destination, another tenant, malformed
 * targets) are trusted disposable fixtures written by the owning role, as in ConcurrentRefundsIT.
 * The notice authorizes, blocks and deduplicates nothing and never enters the approval digest.
 */
@Tag("LUW-P1")
class PriorRefundNoticeIT {

  static final String READER = "console_prior_refund_notice";
  static final String SCHEMA = "fuzegate.console-prior-refund-notice.v1";
  static final String GLOBEX = "tenant-globex";
  static final String ZERO = "sha256:" + "0".repeat(64);

  private TransactionHarness t;
  private ProviderProxy proxy;

  @AfterEach
  void close() throws Exception {
    if (proxy != null) {
      proxy.close();
    }
    if (t != null) {
      t.close();
    }
  }

  // ------------------------------------------------------------------------------ helpers

  /** A refund through a provider proxy that drops the response: UNKNOWN, hold HELD_UNKNOWN. */
  private ActionId unknownRefund(String order, long minor) throws Exception {
    proxy = new ProviderProxy(t.h.world.p.provider.baseUrl());
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            proxy.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            null,
            Clock.systemUTC());
    ActionId action = pending(order, minor);
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    assertThat(t.state(action)).isEqualTo("UNKNOWN");
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(action)).isEqualTo("HELD_UNKNOWN");
    return action;
  }

  /** A new-key refund proposal awaiting its own exact-action approval. */
  private ActionId pending(String order, long minor) throws SQLException {
    var proposed = t.propose(order, minor);
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.state(action)).isEqualTo("AWAITING_APPROVAL");
    return action;
  }

  private String approvalOf(ActionId action) throws SQLException {
    return t.store.latestApproval(action).orElseThrow().approvalId();
  }

  private ConsoleReads reads(DataSource control) {
    return new ConsoleReads(new Transactions(control));
  }

  private DataSource control() {
    return t.h.world.dataSource(DbRole.CONTROL);
  }

  /** The console approval read of the action's request, as the given human. */
  private JsonObject read(ConsoleReads reads, HumanPrincipal who, ActionId action)
      throws SQLException {
    String approval = approvalOf(action);
    ApprovalView view = t.h.approvals.view(who, approval);
    return reads.approval(who, view);
  }

  private JsonObject read(ActionId action) throws SQLException {
    return read(reads(control()), DispatchHarness.alice(), action);
  }

  private static JsonObject notice(JsonObject read) {
    assertThat(read.get("prior_refund_notice"))
        .as("the approval read carries the advisory notice")
        .isPresent();
    return (JsonObject) read.get("prior_refund_notice").orElseThrow();
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static boolean flag(JsonObject o, String name) {
    return ((JsonBoolean) o.get(name).orElseThrow()).value();
  }

  private static List<JsonObject> items(JsonObject notice) {
    List<JsonObject> out = new ArrayList<>();
    for (JsonValue v : ((JsonArray) notice.get("items").orElseThrow()).items()) {
      out.add((JsonObject) v);
    }
    return out;
  }

  private static List<String> ids(JsonObject notice) {
    return items(notice).stream().map(i -> text(i, "action_id")).toList();
  }

  private static List<String> matchedOn(JsonObject item) {
    return ((JsonArray) item.get("matched_on").orElseThrow())
        .items().stream().map(v -> ((JsonString) v).value()).toList();
  }

  private static void onlyStatus(JsonObject notice, String status) {
    assertThat(notice.members().keySet()).containsExactlyInAnyOrder("schema_version", "status");
    assertThat(text(notice, "schema_version")).isEqualTo(SCHEMA);
    assertThat(text(notice, "status")).isEqualTo(status);
  }

  private static void available(JsonObject notice) {
    assertThat(text(notice, "schema_version")).isEqualTo(SCHEMA);
    assertThat(text(notice, "status")).isEqualTo("AVAILABLE");
    assertThat(notice.members().keySet())
        .containsExactlyInAnyOrder("schema_version", "status", "observed_at", "truncated", "items");
  }

  /** The trusted target of a broker-resolved refund: [order, payment, destination]. */
  private String[] target(ActionId action) throws SQLException {
    ResolvedAction resolved = t.store.resolvedAction(action).orElseThrow();
    String order = null;
    String payment = null;
    for (var ref : resolved.targets()) {
      if (ref.kind() == ResourceKind.ORDER) {
        order = ref.id().value();
      } else if (ref.kind() == ResourceKind.PAYMENT) {
        payment = ref.id().value();
      }
    }
    return new String[] {order, payment, resolved.destination().orElseThrow().id().value()};
  }

  /** A canonical-looking resolved refund body (trusted disposable fixture). */
  static String body(
      String action, String tenant, String order, String payment, String destination, long minor) {
    return "{\"action_id\":\""
        + action
        + "\",\"destination\":{\"destination_class\":\"PAYMENT_PROVIDER\",\"destination_id\":\""
        + destination
        + "\"},\"identity\":{\"tenant_id\":\""
        + tenant
        + "\"},\"operation\":\"refund.create\",\"operation_arguments\":{\"refund.create\":"
        + "{\"amount\":{\"currency\":\"USD\",\"minor_units\":"
        + minor
        + "},\"order_id\":\""
        + order
        + "\",\"reason_code\":\"DAMAGED\"}},\"targets\":[{\"kind\":\"CUSTOMER\",\"resource_id\":"
        + "\"cust-A\"},{\"kind\":\"ORDER\",\"resource_id\":\""
        + order
        + "\"},{\"kind\":\"PAYMENT\",\"resource_id\":\""
        + payment
        + "\"}]}";
  }

  /**
   * A trusted disposable fixture refund action of {@code tenant}, bound to the given task version,
   * moved through VALIDATED to {@code state} (READY or AWAITING_APPROVAL), with an optional
   * resolved body (null: none is written).
   */
  private String fixture(
      String tenant,
      String taskId,
      long contractVersion,
      String contractDigest,
      String state,
      Instant createdAt,
      String bodyOrNull)
      throws SQLException {
    String id = "act-prn-" + UUID.randomUUID();
    B2World w = t.h.world;
    w.owner(
        "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
            + " idempotency_key, request_digest, state, created_at, updated_at)"
            + " values (?, ?, 'refund.create', ?, ?, ?, 'PROPOSED', ?, ?)",
        id,
        tenant,
        "req-" + UUID.randomUUID(),
        "idem-" + UUID.randomUUID(),
        ZERO,
        Timestamp.from(createdAt),
        Timestamp.from(createdAt));
    w.owner(
        "update fuzegate.actions set action_digest = ?, task_id = ?, contract_version = ?,"
            + " contract_digest = ?, lifecycle_generation = 2 where action_id = ?",
        ZERO,
        taskId,
        (int) contractVersion,
        contractDigest,
        id);
    for (String next : List.of("VALIDATED", state)) {
      w.owner(
          "update fuzegate.actions set state = ?, state_version = state_version + 1"
              + " where action_id = ?",
          next,
          id);
    }
    if (bodyOrNull != null) {
      w.owner(
          "insert into fuzegate.resolved_actions (action_id, tenant_id, action_digest,"
              + " canonical_body) values (?, ?, ?, ?)",
          id,
          tenant,
          ZERO,
          bodyOrNull.replace("@ID@", id).getBytes(StandardCharsets.UTF_8));
    }
    return id;
  }

  private String fixture(TaskContract task, String state, Instant at, String bodyOrNull)
      throws SQLException {
    return fixture(
        B2World.TENANT,
        task.taskId().value(),
        task.contractVersion(),
        task.contractDigest().value(),
        state,
        at,
        bodyOrNull);
  }

  /** Moves a fixture READY action to a final state (it then no longer qualifies). */
  private void deny(String fixture) throws SQLException {
    t.h.world.owner(
        "update fuzegate.actions set state = 'DENIED', state_version = state_version + 1"
            + " where action_id = ?",
        fixture);
  }

  private static HumanPrincipal human(String tenant, String principal, String subject) {
    return new HumanPrincipal(
        new TenantId(tenant),
        new PrincipalId(principal),
        new VerifiedHuman(
            DispatchHarness.ISSUER,
            subject,
            Instant.now().minusSeconds(10),
            MfaAssurance.DEVELOPMENT_SIMULATED,
            Instant.now().plusSeconds(300)));
  }

  /** An ACTIVE principal of {@code tenant}, mapped to the test IdP, holding the given role. */
  private void principal(String tenant, String principal, String subject, String role, String op)
      throws SQLException {
    B2World w = t.h.world;
    w.owner(
        "insert into fuzegate.principals (tenant_id, principal_id, status)"
            + " values (?, ?, 'ACTIVE') on conflict do nothing",
        tenant,
        principal);
    w.owner(
        "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
            + " values (?, ?, ?, ?, 'ACTIVE') on conflict do nothing",
        DispatchHarness.ISSUER,
        subject,
        tenant,
        principal);
    w.owner(
        "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " values (?, ?, ?, ?) on conflict do nothing",
        tenant,
        principal,
        role,
        op);
  }

  /** Calls the reader directly as a database role; the single row, or the SQL error. */
  private static Map<String, Object> call(
      Connection c, String tenant, String principal, String approval, Integer limit)
      throws SQLException {
    try (PreparedStatement s =
        c.prepareStatement(
            "select authorized, applicable, observed_at, truncated, items::text as items"
                + " from fuzegate.console_prior_refund_notice(?, ?, ?, ?)")) {
      s.setString(1, tenant);
      s.setString(2, principal);
      s.setString(3, approval);
      if (limit == null) {
        s.setNull(4, java.sql.Types.INTEGER);
      } else {
        s.setInt(4, limit);
      }
      try (ResultSet rs = s.executeQuery()) {
        assertThat(rs.next()).isTrue();
        Map<String, Object> row = new java.util.LinkedHashMap<>();
        for (String col :
            List.of("authorized", "applicable", "observed_at", "truncated", "items")) {
          row.put(col, rs.getObject(col));
        }
        assertThat(rs.next()).as("one row").isFalse();
        return row;
      }
    }
  }

  // ------------------------------------------------------------------------------ interception

  /** TEST-ONLY: intercepts the notice statement on a control-role DataSource. */
  static final class Intercept {
    enum Mode {
      PASS,
      FAIL,
      SLOW,
      BARRIER
    }

    volatile Mode mode = Mode.PASS;
    final CountDownLatch executed = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);

    DataSource wrap(DataSource d) {
      return (DataSource)
          Proxy.newProxyInstance(
              DataSource.class.getClassLoader(),
              new Class<?>[] {DataSource.class},
              (proxy, m, args) -> {
                Object out = invoke(d, m, args);
                return out instanceof Connection c ? connection(c) : out;
              });
    }

    private Connection connection(Connection c) {
      return (Connection)
          Proxy.newProxyInstance(
              Connection.class.getClassLoader(),
              new Class<?>[] {Connection.class},
              (proxy, m, args) -> {
                if (m.getName().equals("prepareStatement")
                    && args != null
                    && args[0] instanceof String sql
                    && sql.contains(READER)) {
                  switch (mode) {
                    case FAIL -> throw new SQLException("injected notice failure", "08006");
                    case SLOW -> {
                      try (Statement s = c.createStatement()) {
                        s.execute("select pg_sleep(2)");
                      }
                    }
                    case BARRIER -> {
                      return statement((PreparedStatement) invoke(c, m, args));
                    }
                    case PASS -> {}
                  }
                }
                return invoke(c, m, args);
              });
    }

    private PreparedStatement statement(PreparedStatement s) {
      return (PreparedStatement)
          Proxy.newProxyInstance(
              PreparedStatement.class.getClassLoader(),
              new Class<?>[] {PreparedStatement.class},
              (proxy, m, args) -> {
                Object out = invoke(s, m, args);
                if (m.getName().equals("executeQuery")) {
                  executed.countDown();
                  if (!release.await(60, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("barrier never released");
                  }
                }
                return out;
              });
    }

    private static Object invoke(Object target, Method m, Object[] args) throws Throwable {
      try {
        return m.invoke(target, args);
      } catch (InvocationTargetException e) {
        throw e.getCause();
      }
    }
  }

  // ------------------------------------------------------------------------------ tests

  /**
   * AT-PRN-01: an UNKNOWN original (provider refunded, response lost, HELD_UNKNOWN) is listed on a
   * new-key duplicate's approval read, with genuine order-only and payment-only matches; another
   * order of the same customer, another destination, a final action and the reviewed action itself
   * are not. The digest-bound preview never mentions the original.
   */
  @Test
  @Tag("AT-PRN-01")
  @Tag("LUW-S8")
  void anUnknownOriginalIsListedWithGenuineMatchesAndNonMatches() throws Exception {
    t = new TransactionHarness("prn_01");
    List<String> orders = t.orders(2, 10_000);
    TaskContract task = t.task(orders);
    ActionId original = unknownRefund(orders.get(0), 3_000);
    String[] key = target(original);
    ActionId otherOrder = pending(orders.get(1), 1_000);
    Instant now = Instant.now();
    String orderOnly =
        fixture(task, "READY", now, body("@ID@", B2World.TENANT, key[0], "pay-prn-x", key[2], 500));
    String paymentOnly =
        fixture(
            task, "READY", now, body("@ID@", B2World.TENANT, "order-prn-y", key[1], key[2], 600));
    String otherDestination =
        fixture(
            task,
            "READY",
            now,
            body("@ID@", B2World.TENANT, key[0], key[1], "dest-prn-other", 700));
    String finalOne =
        fixture(task, "READY", now, body("@ID@", B2World.TENANT, key[0], key[1], key[2], 800));
    deny(finalOne);
    ActionId duplicate = pending(orders.get(0), 3_000);

    JsonObject read = read(duplicate);
    JsonObject notice = notice(read);
    available(notice);
    assertThat(flag(notice, "truncated")).isFalse();
    assertThat(Instant.parse(text(notice, "observed_at"))).isAfter(now.minusSeconds(60));
    assertThat(ids(notice))
        .containsExactlyInAnyOrder(original.value(), orderOnly, paymentOnly)
        .doesNotContain(duplicate.value(), otherOrder.value(), otherDestination, finalOne);
    JsonObject u =
        items(notice).stream()
            .filter(i -> text(i, "action_id").equals(original.value()))
            .findFirst()
            .orElseThrow();
    assertThat(text(u, "action_state")).isEqualTo("UNKNOWN");
    assertThat(text(u, "reservation_state")).isEqualTo("HELD_UNKNOWN");
    assertThat(matchedOn(u)).containsExactly("ORDER", "PAYMENT");
    assertThat(flag(u, "same_task")).isTrue();
    JsonObject amount = (JsonObject) u.get("amount").orElseThrow();
    assertThat(((JsonInteger) amount.get("minor_units").orElseThrow()).value()).isEqualTo(3_000);
    assertThat(text(amount, "currency")).isEqualTo("USD");
    for (JsonObject i : items(notice)) {
      if (text(i, "action_id").equals(orderOnly)) {
        assertThat(matchedOn(i)).containsExactly("ORDER");
        assertThat(text(i, "action_state")).isEqualTo("READY");
      }
      if (text(i, "action_id").equals(paymentOnly)) {
        assertThat(matchedOn(i)).containsExactly("PAYMENT");
      }
    }
    // The digest-bound preview is the duplicate's own exact action; it never names the original.
    JsonObject approval = (JsonObject) read.get("approval").orElseThrow();
    String preview =
        new String(
            CanonicalJson.bytes(approval.get("trusted_preview").orElseThrow()),
            StandardCharsets.UTF_8);
    assertThat(preview).doesNotContain(original.value()).contains(duplicate.value());
    // The other order's own approval does not list the original (another order and payment).
    available(notice(read(otherOrder)));
    assertThat(ids(notice(read(otherOrder)))).doesNotContain(original.value());
  }

  /**
   * AT-PRN-05: the qualifying predicate equals the documented union for every combination of the 14
   * action states, no reservation or its 4 states, and no ledger entry or its 4 statuses. A final
   * action still qualifies while its hold or recorded effect is unresolved; it is excluded only
   * when all three are resolved. Unknown values raise.
   */
  @Test
  @Tag("AT-PRN-05")
  void theUnresolvedPredicateIsTheDocumentedUnionForEveryCombination() throws Exception {
    t = new TransactionHarness("prn_05");
    List<String> actionStates =
        List.of(
            "PROPOSED",
            "VALIDATED",
            "DENIED",
            "AWAITING_APPROVAL",
            "READY",
            "RESERVED",
            "INTENT_COMMITTED",
            "DISPATCHING",
            "SUCCEEDED",
            "FAILED_NO_EFFECT",
            "UNKNOWN",
            "CANCEL_REQUESTED",
            "CANCELLED",
            "RECONCILED");
    Set<String> unresolvedActions =
        Set.of(
            "AWAITING_APPROVAL",
            "READY",
            "RESERVED",
            "INTENT_COMMITTED",
            "DISPATCHING",
            "UNKNOWN",
            "CANCEL_REQUESTED");
    List<String> reservations = Arrays.asList(null, "HELD", "HELD_UNKNOWN", "SETTLED", "RELEASED");
    List<String> ledgers = Arrays.asList(null, "RESERVED", "UNKNOWN", "CONFIRMED", "NONE");
    int checked = 0;
    try (Connection c = t.h.world.connect(DbRole.MIGRATOR);
        PreparedStatement s =
            c.prepareStatement("select fuzegate.refund_outcome_unresolved(?, ?, ?)")) {
      for (String a : actionStates) {
        for (String r : reservations) {
          for (String l : ledgers) {
            s.setString(1, a);
            s.setString(2, r);
            s.setString(3, l);
            boolean expected =
                unresolvedActions.contains(a)
                    || "HELD".equals(r)
                    || "HELD_UNKNOWN".equals(r)
                    || "RESERVED".equals(l)
                    || "UNKNOWN".equals(l);
            try (ResultSet rs = s.executeQuery()) {
              assertThat(rs.next()).isTrue();
              assertThat(rs.getBoolean(1)).as(a + "/" + r + "/" + l).isEqualTo(expected);
              assertThat(rs.wasNull()).as("never null: " + a + "/" + r + "/" + l).isFalse();
            }
            checked++;
          }
        }
      }
    }
    assertThat(checked).isEqualTo(14 * 5 * 5);
    for (String[] bad :
        new String[][] {
          {"BOGUS", null, null},
          {null, null, null},
          {"READY", "HELD_FOREVER", null},
          {"READY", null, "MAYBE"}
        }) {
      try (Connection c = t.h.world.connect(DbRole.MIGRATOR);
          PreparedStatement s =
              c.prepareStatement("select fuzegate.refund_outcome_unresolved(?, ?, ?)")) {
        s.setString(1, bad[0]);
        s.setString(2, bad[1]);
        s.setString(3, bad[2]);
        assertThatThrownBy(s::executeQuery)
            .as("unknown value " + Arrays.toString(bad))
            .isInstanceOf(SQLException.class);
      }
    }
  }

  /**
   * AT-PRN-06: tenant isolation. Another tenant's unresolved refund for the same order, payment and
   * destination is never listed; another tenant's approver presenting this tenant's approval id
   * gets exactly the error a missing id gets, and no row; the console read itself is NOT_FOUND.
   */
  @Test
  @Tag("AT-PRN-06")
  @Tag("TINV-04")
  void anotherTenantsRefundAndApproverSeeNothingAcrossTheBoundary() throws Exception {
    t = new TransactionHarness("prn_06");
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    ActionId original = pending(orders.get(0), 2_000);
    String[] key = target(original);
    t.h.world.owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values ('task-globex-prn', 1, ?, ?, ?, 'SANDBOX', '\\x7b7d'::bytea)",
        GLOBEX,
        ZERO,
        TaskContract.SCHEMA_VERSION);
    String globexRefund =
        fixture(
            GLOBEX,
            "task-globex-prn",
            1,
            ZERO,
            "AWAITING_APPROVAL",
            Instant.now(),
            body("@ID@", GLOBEX, key[0], key[1], key[2], 900));
    ActionId duplicate = pending(orders.get(0), 2_000);

    JsonObject notice = notice(read(duplicate));
    available(notice);
    assertThat(ids(notice)).containsExactly(original.value()).doesNotContain(globexRefund);

    principal(GLOBEX, "user-dave", "sub-dave", "ACTION_APPROVER", "refund.create");
    String approval = approvalOf(duplicate);
    String foreign;
    String missing;
    try (Connection c = t.h.world.connect(DbRole.CONTROL)) {
      foreign = sqlError(() -> call(c, GLOBEX, "user-dave", approval, 10));
    }
    try (Connection c = t.h.world.connect(DbRole.CONTROL)) {
      missing = sqlError(() -> call(c, GLOBEX, "user-dave", "apr-prn-missing", 10));
    }
    assertThat(foreign).isEqualTo(missing).doesNotContain(original.value(), approval, key[0]);
    HumanPrincipal dave = human(GLOBEX, "user-dave", "sub-dave");
    assertThatThrownBy(() -> t.h.approvals.view(dave, approval))
        .isInstanceOfSatisfying(
            ControlRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(ApprovalRejection.NOT_FOUND));
  }

  @FunctionalInterface
  interface Sql {
    Object run() throws SQLException;
  }

  private static String sqlError(Sql call) {
    try {
      Object row = call.run();
      throw new AssertionError("expected a refusal, got " + row);
    } catch (SQLException e) {
      return e.getSQLState() + " " + e.getMessage();
    }
  }

  /**
   * AT-PRN-07: only an ACTIVE principal with an unrevoked refund ACTION_APPROVER role sees the
   * notice. Others get NOT_AUTHORIZED with no details while the approval read itself still works; a
   * fresh read after the role is revoked shows no details. (This is not AT-CTS-03b.)
   */
  @Test
  @Tag("AT-PRN-07")
  @Tag("AT-APPR-04")
  void onlyACurrentRefundApproverSeesTheNotice() throws Exception {
    t = new TransactionHarness("prn_07");
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    ActionId original = pending(orders.get(0), 2_000);
    ActionId duplicate = pending(orders.get(0), 2_000);

    assertThat(ids(notice(read(duplicate)))).containsExactly(original.value());

    principal(B2World.TENANT, "user-carol", "sub-carol", "TASK_ACTIVATOR", "-");
    HumanPrincipal carol = human(B2World.TENANT, "user-carol", "sub-carol");
    JsonObject carolRead = read(reads(control()), carol, duplicate);
    assertThat(carolRead.get("approval")).as("the approval read itself works").isPresent();
    onlyStatus(notice(carolRead), "NOT_AUTHORIZED");
    assertThat(new String(CanonicalJson.bytes(carolRead), StandardCharsets.UTF_8))
        .doesNotContain(original.value());

    t.h.world.owner(
        "update fuzegate.control_roles set revoked_at = now() where tenant_id = ?"
            + " and principal_id = ? and role = 'ACTION_APPROVER'",
        B2World.TENANT,
        DispatchHarness.ALICE);
    JsonObject revoked = read(duplicate);
    onlyStatus(notice(revoked), "NOT_AUTHORIZED");
    assertThat(new String(CanonicalJson.bytes(revoked), StandardCharsets.UTF_8))
        .doesNotContain(original.value());
  }

  /**
   * AT-PRN-08: the reviewed action (itself AWAITING_APPROVAL, so qualifying) never lists itself.
   */
  @Test
  @Tag("AT-PRN-08")
  void theReviewedActionNeverListsItself() throws Exception {
    t = new TransactionHarness("prn_08");
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    ActionId first = pending(orders.get(0), 1_000);
    JsonObject alone = notice(read(first));
    available(alone);
    assertThat(ids(alone)).isEmpty();
    ActionId second = pending(orders.get(0), 1_000);
    assertThat(ids(notice(read(first)))).containsExactly(second.value());
    assertThat(ids(notice(read(second)))).containsExactly(first.value());
  }

  /**
   * AT-PRN-09: a failed or timed-out lookup is UNAVAILABLE, never AVAILABLE-and-empty, while the
   * approval read is unaffected. The 1 s timeout is local to the notice transaction: on the same
   * physical connection the setting is back to its default afterwards, and the next read there is
   * AVAILABLE again. A denial is still recorded and still final.
   */
  @Test
  @Tag("AT-PRN-09")
  @Tag("FS-09")
  void aFailedOrTimedOutLookupIsUnavailableAndPoisonsNothing() throws Exception {
    t = new TransactionHarness("prn_09");
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    ActionId original = pending(orders.get(0), 2_000);
    ActionId duplicate = pending(orders.get(0), 2_000);

    Intercept failing = new Intercept();
    failing.mode = Intercept.Mode.FAIL;
    JsonObject failed = read(reads(failing.wrap(control())), DispatchHarness.alice(), duplicate);
    assertThat(failed.get("approval")).isPresent();
    assertThat(failed.get("freshness")).isPresent();
    onlyStatus(notice(failed), "UNAVAILABLE");

    try (Connection physical = t.h.world.connect(DbRole.CONTROL)) {
      SingleConnectionDataSource single = new SingleConnectionDataSource(physical, true);
      Intercept slow = new Intercept();
      slow.mode = Intercept.Mode.SLOW;
      ConsoleReads reads = reads(slow.wrap(single));
      long started = System.nanoTime();
      JsonObject timedOut = read(reads, DispatchHarness.alice(), duplicate);
      assertThat(timedOut.get("approval")).isPresent();
      onlyStatus(notice(timedOut), "UNAVAILABLE");
      assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
          .as("the injected 2 s statement was cut by the local timeout")
          .isLessThan(1_900);
      physical.setAutoCommit(true);
      try (Statement s = physical.createStatement();
          ResultSet rs = s.executeQuery("show statement_timeout")) {
        assertThat(rs.next()).isTrue();
        assertThat(rs.getString(1)).as("SET LOCAL did not leak").isEqualTo("0");
      }
      slow.mode = Intercept.Mode.PASS;
      JsonObject later = read(reads, DispatchHarness.alice(), duplicate);
      available(notice(later));
      assertThat(ids(notice(later))).containsExactly(original.value());
    }

    String approval = approvalOf(duplicate);
    ApprovalService.DecisionResult denied =
        t.h.approvals.decide(
            DispatchHarness.alice(),
            approval,
            ApprovalRules.Decision.DENY,
            t.h.reviewedPreview(approval),
            Map.of());
    assertThat(denied.status()).isEqualTo("DENIED");
    assertThat(t.state(duplicate)).isEqualTo("DENIED");
    assertThat(t.reservation(duplicate)).isEqualTo("NONE");
  }

  /**
   * AT-PRN-10: one observation is one snapshot. Held right after its statement executed while the
   * UNKNOWN original reconciles, the answer still lists it as UNKNOWN with an earlier observation
   * time; the next read lists nothing, with a later time.
   */
  @Test
  @Tag("AT-PRN-10")
  @Tag("AT-RECON-01")
  void anObservationKeepsItsSnapshotAndTheNextReadSeesTheChange() throws Exception {
    t = new TransactionHarness("prn_10");
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    ActionId original = unknownRefund(orders.get(0), 3_000);
    ActionId duplicate = pending(orders.get(0), 3_000);

    Intercept barrier = new Intercept();
    barrier.mode = Intercept.Mode.BARRIER;
    ConsoleReads held = reads(barrier.wrap(control()));
    String approval = approvalOf(duplicate);
    ApprovalView view = t.h.approvals.view(DispatchHarness.alice(), approval);
    CompletableFuture<JsonObject> first =
        CompletableFuture.supplyAsync(() -> held.approval(DispatchHarness.alice(), view));
    assertThat(barrier.executed.await(60, TimeUnit.SECONDS)).as("the observation ran").isTrue();
    assertThat(t.reconciler.sweep(10)).isNotEmpty();
    assertThat(t.state(original)).isEqualTo("RECONCILED");
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(original)).isEqualTo("SETTLED");
    Instant reconciledAt = Instant.now();
    barrier.release.countDown();

    JsonObject before = notice(first.get(60, TimeUnit.SECONDS));
    available(before);
    assertThat(ids(before)).containsExactly(original.value());
    assertThat(text(items(before).get(0), "action_state")).isEqualTo("UNKNOWN");
    assertThat(Instant.parse(text(before, "observed_at"))).isBefore(reconciledAt);

    JsonObject after = notice(read(duplicate));
    available(after);
    assertThat(ids(after)).isEmpty();
    assertThat(Instant.parse(text(after, "observed_at"))).isAfter(reconciledAt);
  }

  /**
   * AT-PRN-11: observation is per view. A duplicate's read lists a second pending duplicate created
   * after its own request opened; each pending duplicate lists the other.
   */
  @Test
  @Tag("AT-PRN-11")
  void pendingDuplicatesSeeEachOtherAtViewTime() throws Exception {
    t = new TransactionHarness("prn_11");
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    ActionId d1 = pending(orders.get(0), 1_500);
    JsonObject early = notice(read(d1));
    assertThat(ids(early)).isEmpty();
    ActionId d2 = pending(orders.get(0), 1_500);
    JsonObject later = notice(read(d1));
    assertThat(ids(later)).containsExactly(d2.value());
    assertThat(text(items(later).get(0), "action_state")).isEqualTo("AWAITING_APPROVAL");
    assertThat(Instant.parse(text(later, "observed_at")))
        .isAfter(Instant.parse(text(early, "observed_at")));
    assertThat(ids(notice(read(d2)))).containsExactly(d1.value());
  }

  /**
   * AT-PRN-12: the notice never enters the digest-bound preview. Across reads whose notices differ,
   * the trusted preview and its digest are byte-identical and equal to the stored record. A
   * decision document with an added notice member is refused as malformed, a digest over the
   * preview plus the notice is PREVIEW_CHANGED, and the original digest is accepted.
   */
  @Test
  @Tag("AT-PRN-12")
  @Tag("INV-06")
  @Tag("ADV-05")
  void theNoticeNeverEntersTheDigestBoundPreview() throws Exception {
    t = new TransactionHarness("prn_12");
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    ActionId original = pending(orders.get(0), 2_000);
    ActionId duplicate = pending(orders.get(0), 2_000);
    String approval = approvalOf(duplicate);

    JsonObject first = read(duplicate);
    assertThat(ids(notice(first))).containsExactly(original.value());
    String originalApproval = approvalOf(original);
    t.h.approvals.decide(
        DispatchHarness.alice(),
        originalApproval,
        ApprovalRules.Decision.DENY,
        t.h.reviewedPreview(originalApproval),
        Map.of());
    JsonObject second = read(duplicate);
    assertThat(ids(notice(second))).isEmpty();

    JsonObject a1 = (JsonObject) first.get("approval").orElseThrow();
    JsonObject a2 = (JsonObject) second.get("approval").orElseThrow();
    byte[] p1 = CanonicalJson.bytes(a1.get("trusted_preview").orElseThrow());
    byte[] p2 = CanonicalJson.bytes(a2.get("trusted_preview").orElseThrow());
    assertThat(p2).isEqualTo(p1);
    assertThat(text(a2, "trusted_preview_digest")).isEqualTo(text(a1, "trusted_preview_digest"));
    Map<String, Object> stored =
        t.h
            .world
            .query(
                "select preview_body, preview_digest from fuzegate.approval_requests"
                    + " where approval_id = ?",
                approval)
            .get(0);
    assertThat((byte[]) stored.get("preview_body")).isEqualTo(p1);
    assertThat(stored.get("preview_digest")).isEqualTo(text(a1, "trusted_preview_digest"));
    assertThat(new String(p1, StandardCharsets.UTF_8))
        .doesNotContain("prior_refund_notice")
        .doesNotContain(original.value());

    RefundCreateArguments args =
        (RefundCreateArguments) t.store.resolvedAction(duplicate).orElseThrow().arguments();
    String token = t.control.alice();
    String digest = text(a1, "trusted_preview_digest");
    String confirmation =
        "\"confirmation\":{\"TARGET\":\""
            + args.orderId().value()
            + "\",\"AMOUNT\":\""
            + Amounts.display(args.amount())
            + "\"}";
    var extra =
        t.control.post(
            "/control/v1/approvals/" + approval + "/decision",
            token,
            "{\"decision\":\"APPROVE\",\"preview_digest\":\""
                + digest
                + "\","
                + confirmation
                + ",\"prior_refund_notice\":{\"status\":\"AVAILABLE\"}}");
    assertThat(extra.statusCode()).isEqualTo(400);
    JsonObject.Builder withNotice = JsonObject.builder();
    ((JsonObject) a1.get("trusted_preview").orElseThrow()).members().forEach(withNotice::put);
    withNotice.put("prior_refund_notice", first.get("prior_refund_notice").orElseThrow());
    Digest tampered = Digests.of(DigestDomain.APPROVAL_PREVIEW, withNotice.build());
    assertThatThrownBy(
            () ->
                t.h.approvals.decide(
                    DispatchHarness.alice(),
                    approval,
                    ApprovalRules.Decision.APPROVE,
                    tampered,
                    Map.of(
                        ConfirmationField.TARGET,
                        args.orderId().value(),
                        ConfirmationField.AMOUNT,
                        Amounts.display(args.amount()))))
        .isInstanceOfSatisfying(
            ControlRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(ApprovalRejection.PREVIEW_CHANGED));
    assertThat(t.approve(duplicate).statusCode()).isEqualTo(200);
    assertThat(
            t.h.world.query(
                "select status from fuzegate.approval_requests where approval_id = ?", approval))
        .singleElement()
        .satisfies(r -> assertThat(r.get("status")).isEqualTo("APPROVED"));
  }

  /** The original's action state, reservation state and ledger status, read as the owner. */
  private Map<String, Object> facts(ActionId action) throws SQLException {
    List<Map<String, Object>> rows =
        t.h.world.query(
            "select a.state as action_state, r.state as reservation_state,"
                + " l.status as ledger_status from fuzegate.actions a"
                + " left join fuzegate.reservations r on r.action_id = a.action_id"
                + " left join fuzegate.side_effect_ledger l on l.action_id = a.action_id"
                + " where a.action_id = ?",
            action.value());
    assertThat(rows).hasSize(1);
    return rows.get(0);
  }

  /**
   * AT-PRN-14 (LUW-P1 follow-up; replaces the earlier test that accepted either outcome for Bob's
   * view): dual control and typed confirmation are unchanged, and each approver sees their own,
   * later observation. A 60.00 duplicate (dual control above 50.00) of an UNKNOWN 30.00 original.
   * Alice's read lists the UNKNOWN original; a wrong typed amount is refused; her approval leaves
   * the request PENDING (1 of 2) and a second vote by her is refused. The original is reconciled by
   * the real reconciler; settlement is run by the real settlement service only when {@code settle}.
   * The states before Bob's read are asserted exactly, never branched on. Bob's approval completes
   * the quorum with the same preview digest; the approved duplicate is never advanced, so it has no
   * reservation, no execution attempt and no provider effect. The observed states are recorded as
   * create-new evidence.
   */
  private void dualControl(String name, boolean settle) throws Exception {
    t = new TransactionHarness(name);
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    String order = orders.get(0);
    ActionId original = unknownRefund(order, 3_000);
    assertThat(facts(original))
        .containsEntry("action_state", "UNKNOWN")
        .containsEntry("reservation_state", "HELD_UNKNOWN")
        .containsEntry("ledger_status", "UNKNOWN");
    ActionId duplicate = pending(order, 6_000);
    String approval = approvalOf(duplicate);
    principal(B2World.TENANT, "user-bob", "sub-bob", "ACTION_APPROVER", "refund.create");
    HumanPrincipal alice = DispatchHarness.alice();
    HumanPrincipal bob = human(B2World.TENANT, "user-bob", "sub-bob");

    JsonObject aliceRead = read(reads(control()), alice, duplicate);
    JsonObject aliceApproval = (JsonObject) aliceRead.get("approval").orElseThrow();
    assertThat(((JsonInteger) aliceApproval.get("approvals_required").orElseThrow()).value())
        .isEqualTo(2);
    JsonObject aliceNotice = notice(aliceRead);
    available(aliceNotice);
    assertThat(ids(aliceNotice)).containsExactly(original.value());
    assertThat(text(items(aliceNotice).get(0), "action_state")).isEqualTo("UNKNOWN");
    assertThat(text(items(aliceNotice).get(0), "reservation_state")).isEqualTo("HELD_UNKNOWN");

    RefundCreateArguments args =
        (RefundCreateArguments) t.store.resolvedAction(duplicate).orElseThrow().arguments();
    Digest digest = new Digest(text(aliceApproval, "trusted_preview_digest"));
    assertThat(
            t.h.world.query(
                "select preview_digest from fuzegate.approval_requests where approval_id = ?",
                approval))
        .singleElement()
        .satisfies(r -> assertThat(r.get("preview_digest")).isEqualTo(digest.value()));
    Map<ConfirmationField, String> typed =
        Map.of(
            ConfirmationField.TARGET,
            args.orderId().value(),
            ConfirmationField.AMOUNT,
            Amounts.display(args.amount()));
    assertThatThrownBy(
            () ->
                t.h.approvals.decide(
                    alice,
                    approval,
                    ApprovalRules.Decision.APPROVE,
                    digest,
                    Map.of(
                        ConfirmationField.TARGET,
                        args.orderId().value(),
                        ConfirmationField.AMOUNT,
                        "1.00 USD")))
        .isInstanceOfSatisfying(
            ControlRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(ApprovalRejection.CONFIRMATION_MISMATCH));
    ApprovalService.DecisionResult one =
        t.h.approvals.decide(alice, approval, ApprovalRules.Decision.APPROVE, digest, typed);
    assertThat(one.status()).isEqualTo("PENDING");
    assertThat(one.approvals()).isEqualTo(1);
    assertThat(one.required()).isEqualTo(2);
    assertThatThrownBy(
            () ->
                t.h.approvals.decide(
                    alice, approval, ApprovalRules.Decision.APPROVE, digest, typed))
        .isInstanceOf(ControlRejectedException.class);

    // The real reconciler; then, only in case B, the real settlement service.
    assertThat(t.reconciler.sweep(10))
        .containsExactly(dev.fuzegate.broker.action.Reconciler.Result.RECONCILED_SUCCEEDED);
    Map<String, Object> reconciled = facts(original);
    assertThat(reconciled)
        .containsEntry("action_state", "RECONCILED")
        .containsEntry("reservation_state", "HELD_UNKNOWN")
        .containsEntry("ledger_status", "UNKNOWN");
    Map<String, Object> beforeBob = reconciled;
    if (settle) {
      assertThat(t.settlement.settleDue(10)).isEqualTo(1);
      beforeBob = facts(original);
      assertThat(beforeBob)
          .containsEntry("action_state", "RECONCILED")
          .containsEntry("reservation_state", "SETTLED")
          .containsEntry("ledger_status", "CONFIRMED");
    }
    Instant changedAt = Instant.now();

    JsonObject bobRead = read(reads(control()), bob, duplicate);
    JsonObject bobApproval = (JsonObject) bobRead.get("approval").orElseThrow();
    assertThat(text(bobApproval, "trusted_preview_digest")).isEqualTo(digest.value());
    JsonObject bobNotice = notice(bobRead);
    available(bobNotice);
    assertThat(Instant.parse(text(bobNotice, "observed_at")))
        .isAfter(Instant.parse(text(aliceNotice, "observed_at")))
        .isAfter(changedAt);
    if (settle) {
      assertThat(ids(bobNotice)).as("a fully resolved original is not listed").isEmpty();
    } else {
      assertThat(ids(bobNotice))
          .as("listed by the union: its hold is unresolved")
          .containsExactly(original.value());
      JsonObject item = items(bobNotice).get(0);
      assertThat(text(item, "action_state")).isEqualTo("RECONCILED");
      assertThat(text(item, "reservation_state")).isEqualTo("HELD_UNKNOWN");
      assertThat(text(item, "effect_status")).isEqualTo("UNKNOWN");
    }

    ApprovalService.DecisionResult two =
        t.h.approvals.decide(bob, approval, ApprovalRules.Decision.APPROVE, digest, typed);
    assertThat(two.status()).isEqualTo("APPROVED");
    assertThat(two.approvals()).isEqualTo(2);
    // The newly approved duplicate is never advanced or dispatched.
    assertThat(t.state(duplicate)).isEqualTo("AWAITING_APPROVAL");
    assertThat(t.reservation(duplicate)).isEqualTo("NONE");
    assertThat(
            t.h.world.single(
                "select count(*) from fuzegate.execution_attempts where action_id = ?",
                duplicate.value()))
        .isZero();
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.executor.dispatches.get()).isEqualTo(1);

    Map<String, Object> evidence = new java.util.LinkedHashMap<>();
    evidence.put("case", settle ? "B settled" : "A reconciled, not settled");
    evidence.put("original", original.value());
    evidence.put("duplicate", duplicate.value());
    evidence.put("original_after_reconcile", stringify(reconciled));
    evidence.put("original_before_bob", stringify(beforeBob));
    evidence.put(
        "alice_notice", new String(CanonicalJson.bytes(aliceNotice), StandardCharsets.UTF_8));
    evidence.put("bob_notice", new String(CanonicalJson.bytes(bobNotice), StandardCharsets.UTF_8));
    evidence.put(
        "votes",
        List.of(one.status() + " " + one.approvals(), two.status() + " " + two.approvals()));
    evidence.put("duplicate_reservation", t.reservation(duplicate));
    evidence.put("provider_refunds_for_order", t.providerRefunds(order).size());
    t.h.world.evidence("AT-PRN-14-" + (settle ? "B" : "A"), evidence);
  }

  private static Map<String, Object> stringify(Map<String, Object> row) {
    Map<String, Object> out = new java.util.LinkedHashMap<>();
    row.forEach((k, v) -> out.put(k, v == null ? null : String.valueOf(v)));
    return out;
  }

  /**
   * AT-PRN-14, case A: the original is reconciled by the real reconciler but not yet settled; its
   * hold is still HELD_UNKNOWN and its ledger entry UNKNOWN, so Bob's later observation lists it
   * through the union predicate, as RECONCILED / HELD_UNKNOWN.
   */
  @Test
  @Tag("AT-PRN-14")
  @Tag("AT-APPR-05")
  @Tag("AT-APPR-08")
  void dualControlCaseAReconciledButStillHeldIsListedByTheUnion() throws Exception {
    dualControl("prn_14a", false);
  }

  /**
   * AT-PRN-14, case B: the original is reconciled and then settled by the real settlement service
   * (SETTLED, ledger CONFIRMED); Bob's later observation omits it.
   */
  @Test
  @Tag("AT-PRN-14")
  @Tag("AT-APPR-05")
  @Tag("AT-APPR-08")
  void dualControlCaseBSettledOriginalIsNoLongerListed() throws Exception {
    dualControl("prn_14b", true);
  }

  /**
   * AT-PRN-15: database privileges. Among runtime roles only the control role may execute the
   * reader (PUBLIC may not; the helpers are executable by none of them); it is SECURITY DEFINER
   * with a pinned search_path; the control role still cannot SELECT resolved_actions; another role
   * is refused; an unauthorized call returns authorized = false and nothing else.
   */
  @Test
  @Tag("AT-PRN-15")
  @Tag("INV-02")
  void onlyTheControlRoleMayCallTheReaderAndItRevealsNothingToOthers() throws Exception {
    t = new TransactionHarness("prn_15");
    List<String> orders = t.orders(1, 10_000);
    t.task(orders);
    ActionId original = pending(orders.get(0), 2_000);
    ActionId duplicate = pending(orders.get(0), 2_000);
    String reader = "fuzegate.console_prior_refund_notice(text, text, text, integer)";
    for (DbRole role : DbRole.values()) {
      if (role == DbRole.MIGRATOR) {
        continue;
      }
      List<Map<String, Object>> rows =
          t.h.world.query(
              "select has_function_privilege(?, ?, 'EXECUTE') as reader,"
                  + " has_function_privilege(?, 'fuzegate.refund_outcome_unresolved(text, text,"
                  + " text)', 'EXECUTE') as predicate,"
                  + " has_function_privilege(?, 'fuzegate.refund_target_key(text, text, bytea)',"
                  + " 'EXECUTE') as target_key",
              role.roleName(),
              reader,
              role.roleName(),
              role.roleName());
      assertThat(rows.get(0).get("reader")).as(role.name()).isEqualTo(role == DbRole.CONTROL);
      assertThat(rows.get(0).get("predicate")).as(role.name()).isEqualTo(false);
      assertThat(rows.get(0).get("target_key")).as(role.name()).isEqualTo(false);
    }
    assertThat(
            t.h.world.query(
                "select count(*) as n from pg_proc p, aclexplode(p.proacl) a"
                    + " where p.oid = cast(? as regprocedure) and a.grantee = 0",
                reader))
        .singleElement()
        .satisfies(r -> assertThat(((Number) r.get("n")).longValue()).isZero());
    assertThat(
            t.h.world.query(
                "select prosecdef, proconfig::text as config, pg_get_userbyid(proowner) as owner"
                    + " from pg_proc where oid = cast(? as regprocedure)",
                reader))
        .singleElement()
        .satisfies(
            r -> {
              assertThat(r.get("prosecdef")).isEqualTo(true);
              assertThat((String) r.get("config")).contains("search_path=pg_catalog, pg_temp");
              assertThat(r.get("owner")).isEqualTo(DbRole.MIGRATOR.roleName());
            });
    assertThat(
            t.h.world.query(
                "select has_table_privilege('fuzegate_control', 'fuzegate.resolved_actions',"
                    + " 'SELECT') as s"))
        .singleElement()
        .satisfies(r -> assertThat(r.get("s")).isEqualTo(false));
    try (Connection c = t.h.world.connect(DbRole.CONTROL);
        Statement s = c.createStatement()) {
      assertThatThrownBy(() -> s.executeQuery("select count(*) from fuzegate.resolved_actions"))
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("42501"));
    }
    String approval = approvalOf(duplicate);
    try (Connection c = t.h.world.connect(DbRole.BROKER)) {
      String refused = sqlError(() -> call(c, B2World.TENANT, DispatchHarness.ALICE, approval, 10));
      assertThat(refused).startsWith("42501");
    }
    principal(B2World.TENANT, "user-erin", "sub-erin", "TASK_ACTIVATOR", "-");
    try (Connection c = t.h.world.connect(DbRole.CONTROL)) {
      Map<String, Object> unauthorized = call(c, B2World.TENANT, "user-erin", approval, 10);
      assertThat(unauthorized.get("authorized")).isEqualTo(false);
      assertThat(unauthorized.get("applicable")).isNull();
      assertThat(unauthorized.get("observed_at")).isNull();
      assertThat(unauthorized.get("truncated")).isNull();
      assertThat(unauthorized.get("items")).isNull();
      Map<String, Object> ok = call(c, B2World.TENANT, DispatchHarness.ALICE, approval, 10);
      assertThat(ok.get("authorized")).isEqualTo(true);
      assertThat((String) ok.get("items")).contains(original.value());
    }
  }

  /**
   * AT-PRN-16: bounds and input handling. Ten distinct items newest first (ties by action id),
   * truncation only when an eleventh MATCHING item exists (an extra non-matching unresolved
   * candidate does not truncate), an invalid limit is refused, and a malformed, ambiguous or
   * missing candidate target fails the whole observation as UNAVAILABLE instead of disappearing.
   */
  @Test
  @Tag("AT-PRN-16")
  void boundsOrderingTruncationLimitsAndMalformedTargetsFailClosed() throws Exception {
    t = new TransactionHarness("prn_16");
    List<String> orders = t.orders(1, 10_000);
    TaskContract task = t.task(orders);
    ActionId reviewed = pending(orders.get(0), 1_000);
    String[] key = target(reviewed);
    Instant base = Instant.parse("2026-10-08T00:00:00.000Z");
    List<String[]> created = new ArrayList<>();
    for (int i = 0; i < 10; i++) {
      // Two pairs share a millisecond, so the action id breaks the tie.
      Instant at = base.plusMillis(i < 4 ? (i / 2) * 1_000L : i * 1_000L);
      String id =
          fixture(task, "READY", at, body("@ID@", B2World.TENANT, key[0], key[1], key[2], 100 + i));
      created.add(new String[] {at.toString(), id});
    }
    String nonMatching =
        fixture(
            task,
            "READY",
            base.plusSeconds(100),
            body("@ID@", B2World.TENANT, "order-prn-z", "pay-prn-z", key[2], 50));
    JsonObject ten = notice(read(reviewed));
    available(ten);
    assertThat(flag(ten, "truncated")).as("ten matches and one non-match").isFalse();
    List<String> expected =
        created.stream()
            .sorted(Comparator.comparing((String[] c) -> c[0]).reversed().thenComparing(c -> c[1]))
            .map(c -> c[1])
            .toList();
    assertThat(ids(ten)).containsExactlyElementsOf(expected).doesNotContain(nonMatching);
    assertThat(new HashSet<>(ids(ten))).hasSize(10);

    String eleventh =
        fixture(
            task,
            "READY",
            base.plusSeconds(200),
            body("@ID@", B2World.TENANT, key[0], key[1], key[2], 111));
    JsonObject truncated = notice(read(reviewed));
    assertThat(flag(truncated, "truncated")).isTrue();
    assertThat(ids(truncated)).hasSize(10).startsWith(eleventh);
    assertThat(ids(truncated)).doesNotContain(expected.get(expected.size() - 1));
    assertThat(new HashSet<>(ids(truncated))).hasSize(10);

    String approval = approvalOf(reviewed);
    for (Integer limit : Arrays.asList(null, 0, -1, 11)) {
      try (Connection c = t.h.world.connect(DbRole.CONTROL)) {
        assertThat(sqlError(() -> call(c, B2World.TENANT, DispatchHarness.ALICE, approval, limit)))
            .as("limit " + limit)
            .startsWith("22023");
      }
    }
    try (Connection c = t.h.world.connect(DbRole.CONTROL)) {
      Map<String, Object> one = call(c, B2World.TENANT, DispatchHarness.ALICE, approval, 1);
      assertThat(one.get("truncated")).isEqualTo(true);
    }

    // Each broken candidate fails the observation; moving it to a final state restores it.
    String good = body("@ID@", B2World.TENANT, key[0], key[1], key[2], 5);
    List<String> broken =
        Arrays.asList(
            null,
            "not json",
            good.replace(",{\"kind\":\"PAYMENT\",\"resource_id\":\"" + key[1] + "\"}", ""),
            good.replace(
                "{\"kind\":\"CUSTOMER\",\"resource_id\":\"cust-A\"}",
                "{\"kind\":\"ORDER\",\"resource_id\":\"order-prn-twice\"}"),
            good.replace("\"destination_id\":\"" + key[2] + "\"", "\"destination_id\":7"),
            good.replace("\"minor_units\":5", "\"minor_units\":\"5\""),
            good.replace(
                "\"tenant_id\":\"" + B2World.TENANT + "\"", "\"tenant_id\":\"" + GLOBEX + "\""),
            good.replace("\"operation\":\"refund.create\"", "\"operation\":\"customer.reply\""));
    for (String bad : broken) {
      String candidate = fixture(task, "READY", base.plusSeconds(300), bad);
      JsonObject failed = read(reviewed);
      assertThat(failed.get("approval")).isPresent();
      onlyStatus(notice(failed), "UNAVAILABLE");
      deny(candidate);
      available(notice(read(reviewed)));
    }
  }
}
