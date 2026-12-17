package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.Reconciler;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalView;
import dev.fuzegate.control.console.ConsoleReads;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.testing.DbRole;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The console's per-task budget observation ({@code fuzegate.console-task-budget.v1}): what a
 * task's recorded effects use of its cumulative ceilings. Refunds are made by the broker's real
 * transaction (a dropped provider response for UNKNOWN, a dropped request reconciled to no effect
 * for a released hold) and read by the real console read over the control role's real connection
 * against real PostgreSQL. The figures must be exactly the TASK-dimension budget accounts the
 * reservation check charges (read here by the owning role, which the control role cannot do), so
 * the console never shows more headroom than FuzeGate enforces. The observation is advisory: it
 * authorizes, blocks and reserves nothing.
 */
@Tag("AT-BUDGET")
class TaskBudgetUsageIT {

  static final String SCHEMA = "fuzegate.console-task-budget.v1";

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

  private ConsoleReads reads() {
    return new ConsoleReads(new Transactions(t.h.world.dataSource(DbRole.CONTROL)));
  }

  private static HumanPrincipal alice() {
    return DispatchHarness.alice();
  }

  /** A refund approved and dispatched through the harness's current dispatcher. */
  private ActionId approvedAndAdvanced(String order, long minor) throws SQLException {
    ActionId action = pending(order, minor);
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    return action;
  }

  private ActionId pending(String order, long minor) throws SQLException {
    var proposed = t.propose(order, minor);
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.state(action)).isEqualTo("AWAITING_APPROVAL");
    return action;
  }

  /** From now on the executor reaches the provider through a proxy in {@code mode}. */
  private void through(ProviderProxy.Mode mode) throws Exception {
    proxy = new ProviderProxy(t.h.world.p.provider.baseUrl());
    proxy.writes = mode;
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            proxy.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            null,
            Clock.systemUTC());
  }

  private JsonObject budgetOfTask(TaskContract task) {
    JsonObject read = reads().task(alice(), task.taskId().value());
    return budget((JsonObject) read.get("summary").orElseThrow());
  }

  private static JsonObject budget(JsonObject summary) {
    assertThat(summary.get("budget")).as("the task summary carries the budget").isPresent();
    JsonObject budget = (JsonObject) summary.get("budget").orElseThrow();
    assertThat(text(budget, "schema_version")).isEqualTo(SCHEMA);
    assertThat(text(budget, "basis")).isEqualTo("SIDE_EFFECT_LEDGER");
    assertThat(((JsonBoolean) budget.get("advisory_only").orElseThrow()).value()).isTrue();
    assertThat(budget.members().keySet())
        .containsExactlyInAnyOrder(
            "schema_version",
            "basis",
            "advisory_only",
            "contract_version",
            "ceilings",
            "observed_at",
            "money",
            "effects",
            "irreversible_effects");
    return budget;
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static long number(JsonObject o, String name) {
    JsonValue v = o.get(name).orElseThrow();
    return ((JsonInteger) v).value();
  }

  private static JsonObject member(JsonObject o, String name) {
    return (JsonObject) o.get(name).orElseThrow();
  }

  /** The money entry of {@code currency}, or null. */
  private static JsonObject money(JsonObject budget, String currency) {
    for (JsonValue v : ((JsonArray) budget.get("money").orElseThrow()).items()) {
      JsonObject m = (JsonObject) v;
      if (text(m, "currency").equals(currency)) {
        return m;
      }
    }
    return null;
  }

  /** The task's TASK-dimension budget accounts by unit: [reserved, consumed, limit]. */
  private Map<String, long[]> accounts(TaskContract task) throws SQLException {
    Map<String, long[]> out = new HashMap<>();
    for (Map<String, Object> r :
        t.h.world.query(
            "select unit, reserved_amount, consumed_amount, limit_amount"
                + " from fuzegate.budget_accounts where dimension = 'TASK' and dim_key = ?",
            task.taskId().value())) {
      out.put(
          (String) r.get("unit"),
          new long[] {
            ((Number) r.get("reserved_amount")).longValue(),
            ((Number) r.get("consumed_amount")).longValue(),
            ((Number) r.get("limit_amount")).longValue()
          });
    }
    return out;
  }

  /**
   * The console figures are exactly the TASK accounts' reserved (held) and consumed (confirmed)
   * amounts for money, durable effects and irreversible effects (an absent account is zero).
   */
  private void matchesAccounts(JsonObject budget, TaskContract task) throws SQLException {
    Map<String, long[]> accounts = accounts(task);
    long[] none = {0, 0, 0};
    long[] spend = accounts.getOrDefault("MONEY_MINOR_UNITS", none);
    JsonObject usd = money(budget, "USD");
    long heldMinor = usd == null ? 0 : number(usd, "held_minor");
    long confirmedMinor = usd == null ? 0 : number(usd, "confirmed_minor");
    assertThat(new long[] {heldMinor, confirmedMinor})
        .as("money held and confirmed equal the task's money account")
        .containsExactly(spend[0], spend[1]);
    long[] effects = accounts.getOrDefault("EFFECTS", none);
    JsonObject e = member(budget, "effects");
    assertThat(new long[] {number(e, "held"), number(e, "confirmed")})
        .as("effects held and confirmed equal the task's effects account")
        .containsExactly(effects[0], effects[1]);
    long[] irreversible = accounts.getOrDefault("IRREVERSIBLE_EFFECTS", none);
    JsonObject i = member(budget, "irreversible_effects");
    assertThat(new long[] {number(i, "held"), number(i, "confirmed")})
        .as("irreversible effects held and confirmed equal the task's account")
        .containsExactly(irreversible[0], irreversible[1]);
  }

  // ------------------------------------------------------------------------------ tests

  /**
   * AT-BUDGET-01: a confirmed refund, an UNKNOWN one and one still awaiting approval. The console
   * shows the confirmed amount as used, the UNKNOWN amount as held (never as free headroom) and the
   * unapproved one not at all (it reserved nothing), exactly as the task's budget accounts charge
   * them; the same observation reaches the approval read and the action read.
   */
  @Test
  @Tag("AT-BUDGET-01")
  void usedAndHeldAreExactlyWhatTheTaskAccountsCharge() throws Exception {
    t = new TransactionHarness("budget_01");
    List<String> orders = t.orders(3, 10_000);
    TaskContract task = t.task(orders);

    JsonObject empty = budgetOfTask(task);
    assertThat(((JsonArray) empty.get("money").orElseThrow()).items()).isEmpty();
    assertThat(number(member(empty, "effects"), "confirmed")).isZero();
    assertThat(number(member(empty, "effects"), "held")).isZero();
    assertThat(number(empty, "contract_version")).isEqualTo(task.contractVersion());
    assertThat(member(empty, "ceilings")).isEqualTo(task.ceilings().toJson());
    matchesAccounts(empty, task);

    ActionId confirmed = approvedAndAdvanced(orders.get(0), 2_500);
    assertThat(t.state(confirmed)).isEqualTo("SUCCEEDED");
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(confirmed)).isEqualTo("SETTLED");

    through(ProviderProxy.Mode.DROP_RESPONSE);
    ActionId unknown = approvedAndAdvanced(orders.get(1), 3_000);
    assertThat(t.state(unknown)).isEqualTo("UNKNOWN");
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(unknown)).isEqualTo("HELD_UNKNOWN");

    ActionId waiting = pending(orders.get(2), 1_000);

    JsonObject budget = budgetOfTask(task);
    JsonObject usd = money(budget, "USD");
    assertThat(usd).isNotNull();
    assertThat(number(usd, "confirmed_minor")).isEqualTo(2_500);
    assertThat(number(usd, "held_minor")).as("an UNKNOWN refund stays held").isEqualTo(3_000);
    assertThat(number(usd, "unknown_minor")).isEqualTo(3_000);
    JsonObject effects = member(budget, "effects");
    assertThat(number(effects, "confirmed")).isEqualTo(1);
    assertThat(number(effects, "held")).isEqualTo(1);
    assertThat(number(effects, "unknown")).isEqualTo(1);
    assertThat(number(effects, "released")).isZero();
    matchesAccounts(budget, task);

    // The approval read of the waiting refund carries the same observation of the same task.
    String approvalId = t.store.latestApproval(waiting).orElseThrow().approvalId();
    ApprovalView view = t.h.approvals.view(alice(), approvalId);
    JsonObject approval = reads().approval(alice(), view);
    JsonObject fromApproval = budget(member(approval, "task"));
    assertThat(member(fromApproval, "effects")).isEqualTo(effects);
    assertThat(fromApproval.get("money")).isEqualTo(budget.get("money"));
    assertThat(member(fromApproval, "ceilings")).isEqualTo(task.ceilings().toJson());

    JsonObject action = reads().action(alice(), unknown.value());
    JsonObject fromAction = budget(member(action, "task"));
    assertThat(fromAction.get("money")).isEqualTo(budget.get("money"));
  }

  /**
   * AT-BUDGET-02: a request the provider never saw is reconciled to no effect; its hold is released
   * and stops counting, exactly as the task's accounts return it.
   */
  @Test
  @Tag("AT-BUDGET-02")
  void aReconciledNoEffectRefundReturnsItsHold() throws Exception {
    t = new TransactionHarness("budget_02");
    List<String> orders = t.orders(1, 10_000);
    TaskContract task = t.task(orders);
    through(ProviderProxy.Mode.DROP_REQUEST);
    ActionId lost = approvedAndAdvanced(orders.get(0), 3_000);
    assertThat(t.state(lost)).isEqualTo("UNKNOWN");
    t.settlement.settleDue(10);
    JsonObject before = budgetOfTask(task);
    assertThat(number(money(before, "USD"), "held_minor")).isEqualTo(3_000);
    matchesAccounts(before, task);

    assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.ABSENT_NOT_YET_CONCLUSIVE);
    t.reconcilerClock.advance(Duration.ofSeconds(80));
    assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.RECONCILED_NO_EFFECT);
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(lost)).isEqualTo("RELEASED");

    JsonObject after = budgetOfTask(task);
    JsonObject usd = money(after, "USD");
    assertThat(number(usd, "held_minor")).isZero();
    assertThat(number(usd, "confirmed_minor")).isZero();
    assertThat(number(member(after, "effects"), "released")).isEqualTo(1);
    assertThat(number(member(after, "effects"), "held")).isZero();
    matchesAccounts(after, task);
  }

  /**
   * AT-BUDGET-03: the observation is per task. Another task of the same tenant, with no effects of
   * its own, shows nothing of the first task's spending.
   */
  @Test
  @Tag("AT-BUDGET-03")
  void anotherTasksSpendingIsNotCounted() throws Exception {
    t = new TransactionHarness("budget_03");
    List<String> orders = t.orders(2, 10_000);
    TaskContract first = t.task(List.of(orders.get(0)));
    ActionId refund = approvedAndAdvanced(orders.get(0), 4_000);
    assertThat(t.state(refund)).isEqualTo("SUCCEEDED");
    t.settlement.settleDue(10);
    assertThat(number(money(budgetOfTask(first), "USD"), "confirmed_minor")).isEqualTo(4_000);

    TaskContract second = t.task(List.of(orders.get(1)));
    JsonObject other = budgetOfTask(second);
    assertThat(((JsonArray) other.get("money").orElseThrow()).items()).isEmpty();
    assertThat(number(member(other, "effects"), "confirmed")).isZero();
    assertThat(number(member(other, "effects"), "held")).isZero();
    matchesAccounts(other, second);
  }
}
