package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.broker.action.ExecutorPort;
import dev.fuzegate.broker.action.Reconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.adapter.PaymentsDeclarations;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.e2e.RefundWorker.Prepared;
import dev.fuzegate.testing.DbRole;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * LUW-P2 (design {@code luw-p2-refund-containment-design.md} §3, §17, §23) on the production path:
 * real PostgreSQL, the broker's real transaction and ledger, the real approval service and
 * reconciler, and the synthetic provider. A second refund naming the same order or payment is
 * denied inside the reservation transaction while the first holds its claims (HELD or
 * HELD_UNKNOWN); pending approvals hold no claims; claims are released with the reservation's
 * resolution. Every test that approves a conflicting request disables dispatch, so no provider
 * effect is possible in either direction, and asserts the absence of reservation, intent and
 * attempt (not just the provider's count).
 */
@Tag("LUW-P2")
class RefundTargetContainmentIT {

  private TransactionHarness t;
  private ProviderProxy proxy;
  private final List<PolicyRuntime> runtimes = new ArrayList<>();

  @AfterEach
  void close() throws Exception {
    runtimes.forEach(PolicyRuntime::close);
    if (proxy != null) {
      proxy.close();
    }
    if (t != null) {
      t.close();
    }
  }

  // ------------------------------------------------------------------------------ production path

  private ActionId pending(String order, long minor) throws SQLException {
    RefundTransaction.Outcome proposed = t.propose(order, minor);
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.state(action)).isEqualTo("AWAITING_APPROVAL");
    return action;
  }

  private ActionId approved(String order, long minor) throws SQLException {
    ActionId action = pending(order, minor);
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    return action;
  }

  /** A refund whose provider reply is lost: UNKNOWN, its hold HELD_UNKNOWN. */
  private ActionId unknownRefund(String order, long minor) throws Exception {
    proxy = new ProviderProxy(t.h.world.p.provider.baseUrl());
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    var direct = t.executor.dispatcher;
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            proxy.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            null,
            Clock.systemUTC());
    ActionId action = approved(order, minor);
    t.transaction.advance(action);
    assertThat(t.state(action)).isEqualTo("UNKNOWN");
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(action)).isEqualTo("HELD_UNKNOWN");
    t.executor.dispatcher = direct;
    return action;
  }

  /** Approved, interrupted after its fresh checks and before its reservation: READY. */
  private ActionId ready(String order, long minor) throws SQLException {
    ActionId action = approved(order, minor);
    int base = t.executor.resolutions.get();
    t.executor.beforeResolve =
        n -> {
          if (n == base + 2) {
            t.executor.down = true;
          }
        };
    t.transaction.advance(action);
    t.executor.beforeResolve = n -> {};
    t.executor.down = false;
    assertThat(t.state(action)).isEqualTo("READY");
    return action;
  }

  /** READY to RESERVED through the ledger only (interrupted before the intent commits). */
  private JdbcBudgetLedger.ReserveOutcome reserveOnly(ActionId action) throws SQLException {
    ResolvedAction resolved = t.store.resolvedAction(action).orElseThrow();
    ExecutorPort.Resolution fresh =
        t.executor.resolve(
            new RefundServices.ResolutionRequest(
                resolved.identity().tenant(),
                resolved.task().taskId(),
                resolved.task().contractVersion(),
                dev.fuzegate.contracts.model.Environment.SANDBOX,
                (dev.fuzegate.contracts.action.RefundCreateArguments) resolved.arguments()));
    return t.ledger.reserve(
        new JdbcBudgetLedger.ReservationRequest(
            resolved,
            PaymentsDeclarations.SUPPORT,
            PaymentsDeclarations.COST,
            Optional.of(((ExecutorPort.Resolved) fresh).refund().snapshot().recipient())));
  }

  private String reason(ActionId action, String toState) throws SQLException {
    return (String)
        t.h
            .world
            .query(
                "select reason_code from fuzegate.action_state_history where action_id = ?"
                    + " and to_state = ? order by seq desc",
                action.value(),
                toState)
            .get(0)
            .get("reason_code");
  }

  private long count(String sql, ActionId action) throws SQLException {
    return t.h.world.single(sql, action.value());
  }

  /** The action's claims, or an explicit failure when the claims table does not exist at all. */
  private List<Map<String, Object>> claims(ActionId action) throws SQLException {
    try {
      return t.h.world.query(
          "select key_kind, key_value, tenant_id, destination_id, released_at, release_reason"
              + " from fuzegate.refund_target_claims where action_id = ? order by key_kind",
          action.value());
    } catch (SQLException e) {
      if ("42P01".equals(e.getSQLState())) {
        throw new AssertionError(
            "LUW-P2 is not present: fuzegate.refund_target_claims does not exist", e);
      }
      throw e;
    }
  }

  /** -1 when the claims table does not exist (so a test can assert the behaviour first). */
  private long claimCountIfPresent(ActionId action) throws SQLException {
    try {
      return claims(action).size();
    } catch (AssertionError e) {
      return -1;
    }
  }

  private void assertActive(ActionId action, ResolvedAction expectedFrom) throws SQLException {
    List<Map<String, Object>> rows = claims(action);
    assertThat(rows).hasSize(2);
    assertThat(rows).allSatisfy(r -> assertThat(r.get("released_at")).isNull());
    String order = null;
    String payment = null;
    for (var ref : expectedFrom.targets()) {
      if (ref.kind() == ResourceKind.ORDER) {
        order = ref.id().value();
      } else if (ref.kind() == ResourceKind.PAYMENT) {
        payment = ref.id().value();
      }
    }
    assertThat(rows.get(0).get("key_kind")).isEqualTo("ORDER");
    assertThat(rows.get(0).get("key_value")).isEqualTo(order);
    assertThat(rows.get(1).get("key_kind")).isEqualTo("PAYMENT");
    assertThat(rows.get(1).get("key_value")).isEqualTo(payment);
    assertThat(rows)
        .allSatisfy(
            r -> {
              assertThat(r.get("tenant_id")).isEqualTo(B2World.TENANT);
              assertThat(r.get("destination_id"))
                  .isEqualTo(expectedFrom.destination().orElseThrow().id().value());
            });
  }

  private void assertReleased(ActionId action, String why) throws SQLException {
    List<Map<String, Object>> rows = claims(action);
    assertThat(rows).hasSize(2);
    assertThat(rows)
        .allSatisfy(
            r -> {
              assertThat(r.get("released_at")).isNotNull();
              assertThat(r.get("release_reason")).isEqualTo(why);
            });
  }

  private void assertNothingHeld(ActionId action) throws SQLException {
    assertThat(t.reservation(action)).isEqualTo("NONE");
    assertThat(count("select count(*) from fuzegate.execution_intents where action_id = ?", action))
        .as("no execution intent")
        .isZero();
    assertThat(
            count("select count(*) from fuzegate.execution_attempts where action_id = ?", action))
        .as("no execution attempt")
        .isZero();
    assertThat(
            count("select count(*) from fuzegate.side_effect_ledger where action_id = ?", action))
        .as("no side-effect ledger entry")
        .isZero();
    assertThat(t.outboxEntries(action)).as("no dispatch outbox entry").isZero();
  }

  // ------------------------------------------------------------------------------ the tests

  /**
   * AT-P2-01: an APPROVED new-key duplicate of an UNKNOWN / HELD_UNKNOWN refund is denied at
   * reservation. Dispatch is disabled for the conflicting request, and the test asserts the absence
   * of reservation, intent, attempt, ledger entry and claims (a zero provider count alone would
   * prove nothing here). The original is untouched, its claims equal its stored body, the grant is
   * unconsumed, no budget moved, and the agent sees only ACTION_DENIED. (Not LUW-D8d.)
   */
  @Test
  @Tag("AT-P2-01")
  @Tag("AT-RECON-01")
  @Tag("AT-BUD-04")
  void anApprovedConflictingRefundIsDeniedAtReservationWithNothingHeldOrSent() throws Exception {
    t = new TransactionHarness("p2_01");
    String order = t.orders(1, 10_000).get(0);
    TaskContract task = t.task(List.of(order));
    ActionId original = unknownRefund(order, 3_000);
    assertThat(t.providerRefunds(order)).hasSize(1);
    int dispatchesBefore = t.executor.dispatches.get();
    long reservedBefore = t.h.world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount");

    ActionId duplicate = approved(order, 3_000);
    t.executor.dispatchDown = true; // no provider effect is possible for the conflicting request
    RefundTransaction.Step step = t.transaction.advance(duplicate);

    assertThat(step).isEqualTo(RefundTransaction.Step.DENIED);
    assertThat(t.state(duplicate)).isEqualTo("DENIED");
    assertThat(reason(duplicate, "DENIED")).isEqualTo("TARGET_REFUND_UNRESOLVED");
    assertNothingHeld(duplicate);
    assertThat(claims(duplicate)).as("the refused request owns no claim").isEmpty();
    // The original is unaffected and still owns exactly its two claims, equal to its stored body.
    assertThat(t.state(original)).isEqualTo("UNKNOWN");
    assertThat(t.reservation(original)).isEqualTo("HELD_UNKNOWN");
    assertActive(original, t.store.resolvedAction(original).orElseThrow());
    // Nothing moved: no provider call, no budget hold added, and the grant was never consumed.
    assertThat(t.executor.dispatches.get()).isEqualTo(dispatchesBefore);
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.h.world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount"))
        .isEqualTo(reservedBefore);
    String approval = t.store.latestApproval(duplicate).orElseThrow().approvalId();
    assertThat(
            t.h
                .world
                .query(
                    "select consumed_by_attempt_id from fuzegate.approval_grants where approval_id = ?",
                    approval)
                .get(0)
                .get("consumed_by_attempt_id"))
        .isNull();
    // The agent's poll reveals only the generic code, never the other action.
    var status = t.status(duplicate).orElseThrow();
    assertThat(status.reasonCode()).contains("ACTION_DENIED");
    assertThat(status.toString()).doesNotContain(original.value());
  }

  /**
   * AT-P2-03b: two approved refunds on one order from two different tasks reserve concurrently
   * through the production ledger. Exactly one reserves and owns exactly two claims; the other has
   * no reservation, no claims, no budget charge and no intent and stays READY. A freshly
   * constructed ledger on new connections still refuses a third, and the claims are readable
   * through a new connection (persistence across service reconstruction).
   */
  @Test
  @Tag("AT-P2-03b")
  @Tag("AT-BUD-01")
  void twoApprovedRefundsOnOneOrderAcrossTwoTasksReserveExactlyOnce() throws Exception {
    B2World world = new B2World("p2_03b", B2World.onlyBinding(Map.of()));
    PolicyRuntime runtime = world.policyRuntime(world.baselineBundles());
    runtimes.add(runtime);
    RefundWorker w1 = worker("worker-1", world, runtime);
    RefundWorker w2 = worker("worker-2", world, runtime);
    List<String> orders = world.orders(1, 5_000);
    TaskContract task1 = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    TaskContract task2 = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    Prepared p1 = ready(w1, task1, orders.get(0), 1_000);
    Prepared p2 = ready(w2, task2, orders.get(0), 1_000);

    CyclicBarrier together = new CyclicBarrier(2);
    ExecutorService pool = Executors.newFixedThreadPool(2);
    List<Future<JdbcBudgetLedger.ReserveOutcome>> outcomes = new ArrayList<>();
    for (var pair : List.of(Map.entry(w1, p1), Map.entry(w2, p2))) {
      outcomes.add(
          pool.submit(
              (Callable<JdbcBudgetLedger.ReserveOutcome>)
                  () -> {
                    together.await(30, TimeUnit.SECONDS);
                    return pair.getKey().ledger.reserve(pair.getKey().request(pair.getValue()));
                  }));
    }
    JdbcBudgetLedger.ReserveOutcome o1 = outcomes.get(0).get(60, TimeUnit.SECONDS);
    JdbcBudgetLedger.ReserveOutcome o2 = outcomes.get(1).get(60, TimeUnit.SECONDS);
    pool.shutdownNow();

    boolean firstWon = o1 instanceof JdbcBudgetLedger.Reserved;
    JdbcBudgetLedger.ReserveOutcome refused = firstWon ? o2 : o1;
    Prepared winner = firstWon ? p1 : p2;
    Prepared loser = firstWon ? p2 : p1;
    TaskContract loserTask = firstWon ? task2 : task1;
    assertThat(firstWon ? o1 : o2).isInstanceOf(JdbcBudgetLedger.Reserved.class);
    assertThat(refused).isInstanceOf(JdbcBudgetLedger.Denied.class);
    assertThat(((JdbcBudgetLedger.Denied) refused).reason().name())
        .isEqualTo("TARGET_REFUND_UNRESOLVED");

    assertThat(
            world.single(
                "select count(*) from fuzegate.reservations where action_id = ?",
                winner.actionId()))
        .isEqualTo(1);
    assertThat(
            world.single(
                "select count(*) from fuzegate.refund_target_claims where action_id = ?"
                    + " and released_at is null",
                winner.actionId()))
        .as("the winner owns exactly two claims")
        .isEqualTo(2);
    assertThat(w1.currentState(loser.actionId())).isEqualTo("READY");
    assertThat(
            world.single(
                "select count(*) from fuzegate.reservations where action_id = ?", loser.actionId()))
        .isZero();
    assertThat(
            world.single(
                "select count(*) from fuzegate.refund_target_claims where action_id = ?",
                loser.actionId()))
        .isZero();
    assertThat(
            world.single(
                "select count(*) from fuzegate.side_effect_ledger where action_id = ?",
                loser.actionId()))
        .isZero();
    assertThat(
            world.single(
                "select count(*) from fuzegate.execution_intents where action_id = ?",
                loser.actionId()))
        .isZero();
    assertThat(world.accountSum(loserTask, "MONEY_MINOR_UNITS", "reserved_amount"))
        .as("no budget charge for the refused request")
        .isZero();

    // A third request on the same order, through a freshly constructed ledger, is still refused.
    Prepared third = ready(w1, task1, orders.get(0), 500);
    JdbcBudgetLedger fresh = new JdbcBudgetLedger(world.dataSource(DbRole.BROKER));
    JdbcBudgetLedger.ReserveOutcome again = fresh.reserve(w1.request(third));
    assertThat(again).isInstanceOf(JdbcBudgetLedger.Denied.class);
    assertThat(((JdbcBudgetLedger.Denied) again).reason().name())
        .isEqualTo("TARGET_REFUND_UNRESOLVED");
  }

  private RefundWorker worker(String name, B2World world, PolicyRuntime runtime) {
    return new RefundWorker(
        name,
        world,
        world.dataSource(DbRole.BROKER),
        world.dataSource(DbRole.BROKER),
        runtime.decisions(),
        world.p.provider.baseUrl(),
        HostResolver.SYSTEM);
  }

  private static Prepared ready(RefundWorker w, TaskContract task, String order, long minor)
      throws Exception {
    Prepared prepared =
        w.prepare(
            task, task, "run-" + UUID.randomUUID(), order, minor, "idem-" + UUID.randomUUID(), 2);
    assertThat(prepared.stopped()).as("prepared to READY").isEmpty();
    return prepared;
  }

  /**
   * AT-P2-04: pending approvals hold no claims and never block each other. Two requests are both
   * approved before either is advanced; the first to reach reservation progresses (reserves and
   * owns its two claims); the second is denied. While they were only pending, neither owned a claim
   * or a reservation.
   */
  @Test
  @Tag("AT-P2-04")
  void pendingApprovalsHoldNoClaimsAndTheFirstToReachReservationProgresses() throws Exception {
    t = new TransactionHarness("p2_04");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId first = approved(order, 1_000);
    ActionId second = approved(order, 1_000);
    long firstClaimsWhilePending = claimCountIfPresent(first);
    long secondClaimsWhilePending = claimCountIfPresent(second);
    assertThat(t.state(first)).isEqualTo("AWAITING_APPROVAL");
    assertThat(t.state(second)).isEqualTo("AWAITING_APPROVAL");
    assertThat(t.reservation(first)).isEqualTo("NONE");
    assertThat(t.reservation(second)).isEqualTo("NONE");

    t.executor.dispatchDown = true;
    assertThat(t.transaction.advance(first)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.reservation(first))
        .as("the first progressed to its reservation")
        .isEqualTo("HELD");
    RefundTransaction.Step refused = t.transaction.advance(second);

    assertThat(refused)
        .as("the second approved request is denied while the first holds")
        .isEqualTo(RefundTransaction.Step.DENIED);
    assertThat(reason(second, "DENIED")).isEqualTo("TARGET_REFUND_UNRESOLVED");
    assertNothingHeld(second);
    assertThat(firstClaimsWhilePending).as("pending approvals own no claims").isZero();
    assertThat(secondClaimsWhilePending).isZero();
    assertActive(first, t.store.resolvedAction(first).orElseThrow());
    assertThat(claims(second)).isEmpty();
  }

  /**
   * AT-P2-05a: claims persist through UNKNOWN and through RECONCILED while the hold is still
   * HELD_UNKNOWN (read through new connections each time), and an approved duplicate is denied at
   * both stages.
   */
  @Test
  @Tag("AT-P2-05a")
  @Tag("AT-RECON-01")
  void claimsPersistThroughUnknownAndReconciledButUnsettledHolds() throws Exception {
    t = new TransactionHarness("p2_05a");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId original = unknownRefund(order, 3_000);
    ResolvedAction body = t.store.resolvedAction(original).orElseThrow();
    t.executor.dispatchDown = true;

    ActionId whileUnknown = approved(order, 1_000);
    assertThat(t.transaction.advance(whileUnknown)).isEqualTo(RefundTransaction.Step.DENIED);
    assertActive(original, body);

    assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.RECONCILED_SUCCEEDED);
    assertThat(t.state(original)).isEqualTo("RECONCILED");
    assertThat(t.reservation(original)).as("not yet settled").isEqualTo("HELD_UNKNOWN");
    ActionId whileReconciled = approved(order, 1_000);
    assertThat(t.transaction.advance(whileReconciled)).isEqualTo(RefundTransaction.Step.DENIED);
    assertThat(reason(whileReconciled, "DENIED")).isEqualTo("TARGET_REFUND_UNRESOLVED");
    assertActive(original, body);
    assertNothingHeld(whileUnknown);
    assertNothingHeld(whileReconciled);
    assertThat(t.providerRefunds(order)).hasSize(1);
  }

  /**
   * AT-P2-05b: settlement is asynchronous, so a finished (SUCCEEDED) action's claims persist until
   * its reservation is SETTLED; settlement releases both in the same step with reason SETTLED; and
   * then a legitimate later partial refund on the same order proceeds and owns its own claims.
   */
  @Test
  @Tag("AT-P2-05b")
  @Tag("AT-BUD-03")
  void settlementReleasesTheClaimsAndALegitimateLaterPartialRefundProceeds() throws Exception {
    t = new TransactionHarness("p2_05b");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId first = approved(order, 3_000);
    t.transaction.advance(first);
    assertThat(t.state(first)).isEqualTo("SUCCEEDED");
    assertThat(t.reservation(first)).as("settlement has not run").isEqualTo("HELD");
    ResolvedAction body = t.store.resolvedAction(first).orElseThrow();
    assertActive(first, body);

    ActionId early = approved(order, 1_000);
    t.executor.dispatchDown = true;
    assertThat(t.transaction.advance(early)).isEqualTo(RefundTransaction.Step.DENIED);
    assertNothingHeld(early);
    t.executor.dispatchDown = false;

    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertThat(t.reservation(first)).isEqualTo("SETTLED");
    assertReleased(first, "SETTLED");

    ActionId later = approved(order, 2_000);
    t.transaction.advance(later);
    assertThat(t.state(later)).isEqualTo("SUCCEEDED");
    assertActive(later, t.store.resolvedAction(later).orElseThrow());
    assertThat(t.providerRefunds(order)).as("two legitimate, separate refunds").hasSize(2);
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertReleased(later, "SETTLED");
  }

  /**
   * AT-P2-05c: pre-intent releases free the claims: a cancellation before any intent, then an
   * expired reservation; the key is reusable each time. A post-intent hold is never expired and
   * keeps its claims.
   */
  @Test
  @Tag("AT-P2-05c")
  @Tag("AT-BUD-03")
  void cancellationAndExpiryBeforeAnIntentFreeTheClaimsButAPostIntentHoldIsNeverExpired()
      throws Exception {
    t = new TransactionHarness("p2_05c");
    String order = t.orders(1, 10_000).get(0);
    TaskContract task = t.task(List.of(order));

    ActionId a = ready(order, 1_000);
    assertThat(reserveOnly(a)).isInstanceOf(JdbcBudgetLedger.Reserved.class);
    assertThat(t.state(a)).isEqualTo("RESERVED");
    assertActive(a, t.store.resolvedAction(a).orElseThrow());
    ActionId blocked = ready(order, 1_000);
    JdbcBudgetLedger.ReserveOutcome refused = reserveOnly(blocked);
    assertThat(refused).isInstanceOf(JdbcBudgetLedger.Denied.class);
    assertThat(((JdbcBudgetLedger.Denied) refused).reason().name())
        .isEqualTo("TARGET_REFUND_UNRESOLVED");

    assertThat(t.ledger.cancelBeforeIntent(a, false)).isInstanceOf(JdbcBudgetLedger.Applied.class);
    assertThat(t.state(a)).isEqualTo("CANCELLED");
    assertThat(t.reservation(a)).isEqualTo("RELEASED");
    assertReleased(a, "RELEASED");

    // The key is free: the previously refused request now reserves, then expires unsent.
    assertThat(reserveOnly(blocked)).isInstanceOf(JdbcBudgetLedger.Reserved.class);
    assertActive(blocked, t.store.resolvedAction(blocked).orElseThrow());
    t.h.world.expireReservations(task);
    assertThat(t.ledger.expireStale(10)).isEqualTo(1);
    assertThat(t.state(blocked)).isEqualTo("CANCELLED");
    assertReleased(blocked, "RELEASED");

    // Post-intent: committed but undispatched keeps its hold and claims; a TTL never reclaims it.
    ActionId committed = approved(order, 1_000);
    t.executor.dispatchDown = true;
    t.transaction.advance(committed);
    assertThat(t.state(committed)).isEqualTo("INTENT_COMMITTED");
    t.h.world.expireReservations(task);
    assertThat(t.ledger.expireStale(10)).isZero();
    assertThat(t.reservation(committed)).isEqualTo("HELD");
    assertActive(committed, t.store.resolvedAction(committed).orElseThrow());
  }

  /**
   * AT-P2-06: same-key replay returns the existing (denied) action, attempts no claim and sends
   * nothing; after the blocker is resolved, a NEW key proceeds (a new proposal that follows current
   * policy; P2 changes no approval policy).
   */
  @Test
  @Tag("AT-P2-06")
  @Tag("AT-RECON-03")
  void sameKeyReplayReturnsTheDeniedActionAndANewKeyProceedsAfterResolution() throws Exception {
    t = new TransactionHarness("p2_06");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId original = unknownRefund(order, 3_000);
    String key = "idem-" + UUID.randomUUID();
    ActionProposal proposal = TransactionHarness.proposal(order, 3_000, key);
    RefundTransaction.Outcome first = t.transaction.propose(TransactionHarness.run(), proposal);
    assertThat(first.status()).isEqualTo(202);
    ActionId denied = first.action().orElseThrow();
    assertThat(t.approve(denied).statusCode()).isEqualTo(200);
    t.executor.dispatchDown = true;
    assertThat(t.transaction.advance(denied)).isEqualTo(RefundTransaction.Step.DENIED);
    assertThat(reason(denied, "DENIED")).isEqualTo("TARGET_REFUND_UNRESOLVED");

    int dispatches = t.executor.dispatches.get();
    RefundTransaction.Outcome replay = t.transaction.propose(TransactionHarness.run(), proposal);
    assertThat(replay.status()).isEqualTo(200);
    assertThat(replay.action()).contains(denied);
    assertThat(t.state(denied)).isEqualTo("DENIED");
    assertNothingHeld(denied);
    assertThat(claims(denied)).isEmpty();
    assertThat(t.executor.dispatches.get()).isEqualTo(dispatches);

    assertThat(t.reconciler.sweep(10)).containsExactly(Reconciler.Result.RECONCILED_SUCCEEDED);
    assertThat(t.settlement.settleDue(10)).isEqualTo(1);
    assertReleased(original, "SETTLED");

    // A new key after resolution is a new proposal: it reaches its own reservation and claims.
    ActionId reconsidered = approved(order, 3_000);
    assertThat(reconsidered).isNotEqualTo(denied);
    assertThat(t.transaction.advance(reconsidered))
        .isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.reservation(reconsidered)).isEqualTo("HELD");
    assertActive(reconsidered, t.store.resolvedAction(reconsidered).orElseThrow());
  }

  /**
   * AT-P2-09a: a pause cancels the pre-intent reservation through the sweeper and releases its
   * claims, while an UNKNOWN effect of the same task keeps its hold and claims.
   */
  @Test
  @Tag("AT-P2-09a")
  @Tag("AT-TASK-25")
  void aPausedTaskReleasesPreIntentClaimsButAnUnknownEffectKeepsThem() throws Exception {
    t = new TransactionHarness("p2_09a");
    List<String> orders = t.orders(2, 10_000);
    TaskContract task = t.task(orders);
    t.aliceActivates();
    ActionId unknown = unknownRefund(orders.get(0), 1_000);
    ActionId reserved = ready(orders.get(1), 1_000);
    assertThat(reserveOnly(reserved)).isInstanceOf(JdbcBudgetLedger.Reserved.class);
    assertActive(reserved, t.store.resolvedAction(reserved).orElseThrow());

    t.pause(task);
    assertThat(t.stale.sweep(10)).isEqualTo(1);

    assertThat(t.state(reserved)).isEqualTo("CANCELLED");
    assertThat(t.reservation(reserved)).isEqualTo("RELEASED");
    assertReleased(reserved, "RELEASED");
    assertThat(t.state(unknown)).isEqualTo("UNKNOWN");
    assertThat(t.reservation(unknown)).isEqualTo("HELD_UNKNOWN");
    assertActive(unknown, t.store.resolvedAction(unknown).orElseThrow());
  }

  /**
   * AT-P2-09b: a kill refuses a new reservation before any claim (no claim, a kill reason),
   * releases a pre-intent reservation through the sweeper, abandons a
   * committed-but-never-dispatched intent through the reconciler (nothing was sent), and keeps an
   * UNKNOWN effect's hold and claims.
   */
  @Test
  @Tag("AT-P2-09b")
  @Tag("TINV-13")
  void aKillRefusesNewReservationsBeforeAnyClaimAndKeepsUnknownClaims() throws Exception {
    t = new TransactionHarness("p2_09b");
    List<String> orders = t.orders(3, 10_000);
    t.task(orders);
    ActionId unknown = unknownRefund(orders.get(0), 1_000);
    ActionId reserved = ready(orders.get(1), 1_000);
    assertThat(reserveOnly(reserved)).isInstanceOf(JdbcBudgetLedger.Reserved.class);
    ActionId committed = approved(orders.get(2), 1_000);
    t.executor.dispatchDown = true;
    t.transaction.advance(committed);
    assertThat(t.state(committed)).isEqualTo("INTENT_COMMITTED");
    ActionId waiting = approved(orders.get(0), 500);

    // The reconciler keeps running after a kill (TINV-13); hold its lookups so the UNKNOWN effect
    // is genuinely still uncertain when the claims are inspected.
    t.executor.lookupUnavailableUntil = java.time.Instant.now().plusSeconds(600);
    t.executor.dispatchDown = false;
    t.halt();
    // A new reservation is refused by the kill state before any claim is attempted.
    assertThat(t.transaction.advance(waiting)).isEqualTo(RefundTransaction.Step.DENIED);
    assertThat(reason(waiting, "DENIED")).isEqualTo("KILL_STATE_NOT_LIVE");
    assertThat(claims(waiting)).isEmpty();

    assertThat(t.stale.sweep(10)).isEqualTo(1);
    assertThat(t.state(reserved)).isEqualTo("CANCELLED");
    assertReleased(reserved, "RELEASED");
    t.executor.dispatcher.dispatchDue(10);
    t.reconciler.sweep(10);
    assertThat(t.state(committed))
        .as("never dispatched, so provably no effect")
        .isEqualTo("CANCELLED");
    t.settlement.settleDue(10);
    assertThat(t.reservation(committed)).isEqualTo("RELEASED");
    assertReleased(committed, "RELEASED");
    assertThat(t.providerRefunds(orders.get(1))).isEmpty();
    assertThat(t.providerRefunds(orders.get(2))).isEmpty();

    assertThat(t.state(unknown)).isEqualTo("UNKNOWN");
    assertThat(t.reservation(unknown)).isEqualTo("HELD_UNKNOWN");
    assertActive(unknown, t.store.resolvedAction(unknown).orElseThrow());
  }
}
