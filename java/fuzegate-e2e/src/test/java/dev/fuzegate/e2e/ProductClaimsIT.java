package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.Reconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Plan PHASE 10: the six product guarantees, in one walk, judged by the synthetic provider's own
 * records. It proves them for the library path with the test's own permit; it does not prove a
 * packaged service (finding FG-001) or network isolation.
 */
@Tag("CLAIM-1")
@Tag("CLAIM-2")
@Tag("CLAIM-3")
@Tag("CLAIM-4")
@Tag("CLAIM-5")
@Tag("CLAIM-6")
@Tag("AT-PLAN-10")
class ProductClaimsIT {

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

  @Test
  void theSixGuaranteesHoldOnTheSyntheticStack() throws Exception {
    t = new TransactionHarness("plan_p10_claims");
    List<String> orders = t.orders(3, 10_000);
    String orderA = orders.get(0);
    String orderLost = orders.get(1);
    String orderAfterHalt = orders.get(2);
    String orderB = t.h.world.orders(1, 10_000, "cust-plan-b").get(0);
    t.task(orders);

    // CLAIM 1: the agent can only propose. A proposal alone causes no provider effect.
    RefundTransaction.Outcome proposed = t.propose(orderA, 2_500);
    assertThat(proposed.status()).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.state(action)).isEqualTo("AWAITING_APPROVAL");
    assertThat(t.transaction.advance(action))
        .isEqualTo(RefundTransaction.Step.WAITING_FOR_APPROVAL);
    assertThat(t.executor.dispatches.get()).isZero();
    assertThat(t.providerRefunds(orderA)).isEmpty();

    // CLAIM 2: checked against the specific task. Customer B is outside it, below any limit.
    RefundTransaction.Outcome outside = t.propose(orderB, 1_000);
    assertThat(outside.status()).isEqualTo(403);
    assertThat(outside.error()).contains("TASK_SCOPE_VIOLATION");
    assertThat(t.store.latestApproval(outside.action().orElseThrow())).isEmpty();
    assertThat(t.providerRefunds(orderB)).isEmpty();

    // CLAIM 3: a human approves the exact action; exactly that amount is refunded, once.
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.state(action)).isEqualTo("SUCCEEDED");
    List<Map<String, Object>> refunds = t.providerRefunds(orderA);
    assertThat(refunds).hasSize(1);
    assertThat(((Number) refunds.get(0).get("amount_minor")).longValue()).isEqualTo(2_500);
    String approvalId = t.store.latestApproval(action).orElseThrow().approvalId();
    assertThat(t.h.grantOf(approvalId).orElseThrow().get("consumed_by_intent_id"))
        .isEqualTo("att-1-" + action.value());
    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.NOTHING_TO_DO);
    assertThat(t.providerRefunds(orderA)).hasSize(1);

    // CLAIM 4: the agent never sees the provider credential.
    String credential = Files.readString(t.h.credentialFile, StandardCharsets.US_ASCII).strip();
    assertThat(credential).isNotEmpty();
    t.settlement.settleDue(10);
    t.settlement.releaseDue(10);
    String agentView = CanonicalJson.string(t.status(action).orElseThrow().toJson());
    assertThat(agentView).doesNotContain(credential).doesNotContain("grant");

    // CLAIM 5: a lost reply is UNKNOWN, never resent, and reconciled as the one refund.
    proxy = new ProviderProxy(t.h.world.p.provider.baseUrl());
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            proxy.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            null,
            Clock.systemUTC());
    ActionProposal lostProposal =
        TransactionHarness.proposal(orderLost, 3_000, "idem-" + UUID.randomUUID());
    ActionId lost =
        t.transaction.propose(TransactionHarness.run(), lostProposal).action().orElseThrow();
    assertThat(t.approve(lost).statusCode()).isEqualTo(200);
    assertThat(t.transaction.advance(lost)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.state(lost)).isEqualTo("UNKNOWN");
    assertThat(t.providerRefunds(orderLost)).hasSize(1);
    assertThat(t.transaction.advance(lost)).isEqualTo(RefundTransaction.Step.NOTHING_TO_DO);
    assertThat(t.transaction.propose(TransactionHarness.run(), lostProposal).action())
        .contains(lost);
    assertThat(proxy.seen().stream().filter(l -> l.contains("POST")).count()).isEqualTo(1);
    assertThat(t.reconciler.sweep(10)).contains(Reconciler.Result.RECONCILED_SUCCEEDED);
    assertThat(t.state(lost)).isEqualTo("RECONCILED");
    assertThat(t.providerRefunds(orderLost)).hasSize(1);

    // CLAIM 6: after the halt nothing new reaches the provider.
    int dispatches = t.executor.dispatches.get();
    t.halt();
    RefundTransaction.Outcome afterHalt = t.propose(orderAfterHalt, 500);
    assertThat(afterHalt.status()).isNotEqualTo(202);
    afterHalt.action().ifPresent(a -> assertThat(stateOf(a)).isEqualTo("DENIED"));
    t.workers.tick(10);
    assertThat(t.executor.dispatches.get()).isEqualTo(dispatches);
    assertThat(t.providerRefunds(orderAfterHalt)).isEmpty();
  }

  private String stateOf(ActionId action) {
    try {
      return t.state(action);
    } catch (java.sql.SQLException e) {
      throw new IllegalStateException(e);
    }
  }
}
