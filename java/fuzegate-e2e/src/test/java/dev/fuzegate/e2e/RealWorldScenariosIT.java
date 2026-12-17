package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.model.ActionId;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Plan PHASE 9: everyday failure stories, each judged by the synthetic provider's own refund
 * records (the independent oracle). Synthetic tenant and provider only.
 */
@Tag("AT-PLAN-09")
class RealWorldScenariosIT {

  private TransactionHarness t;

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      t.close();
    }
  }

  private ActionId approved(String order, long minor) throws Exception {
    RefundTransaction.Outcome proposed = t.propose(order, minor);
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    return action;
  }

  /** A double click on Approve, then two advances: one refund. */
  @Test
  @Tag("ADV-05")
  void aDuplicateApproveClickProducesOneRefund() throws Exception {
    t = new TransactionHarness("plan_p9_double_click");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId action = approved(order, 1_000);
    assertThat(t.approve(action).statusCode()).as("the second click").isNotEqualTo(500);
    t.transaction.advance(action);
    t.transaction.advance(action);
    assertThat(t.state(action)).isEqualTo("SUCCEEDED");
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
  }

  /** The same key with a different amount after approval is a conflict, not a new action. */
  @Test
  @Tag("ADV-05")
  void anAmountEditedAfterApprovalIsRefused() throws Exception {
    t = new TransactionHarness("plan_p9_edit");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    String key = "idem-" + UUID.randomUUID();
    ActionProposal original = TransactionHarness.proposal(order, 1_000, key);
    RefundTransaction.Outcome proposed = t.transaction.propose(TransactionHarness.run(), original);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);

    RefundTransaction.Outcome edited =
        t.transaction.propose(
            TransactionHarness.run(), TransactionHarness.proposal(order, 9_000, key));
    assertThat(edited.status()).isEqualTo(409);

    t.transaction.advance(action);
    List<java.util.Map<String, Object>> refunds = t.providerRefunds(order);
    assertThat(refunds).hasSize(1);
    assertThat(((Number) refunds.get(0).get("amount_minor")).longValue()).isEqualTo(1_000);
  }

  /** Two workers pick up the same approved action at once: one refund. */
  @Test
  @Tag("INV-08")
  void twoWorkersOnTheSameActionProduceOneRefund() throws Exception {
    t = new TransactionHarness("plan_p9_two_workers");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId action = approved(order, 1_000);
    List<CompletableFuture<Void>> workers = new ArrayList<>();
    for (int i = 0; i < 2; i++) {
      workers.add(
          CompletableFuture.runAsync(
              () -> {
                try {
                  t.transaction.advance(action);
                } catch (Exception e) {
                  // A losing worker may be refused by the database; the oracle decides.
                }
              }));
    }
    for (CompletableFuture<Void> w : workers) {
      w.get(60, TimeUnit.SECONDS);
    }
    t.workers.tick(10);
    assertThat(t.providerRefunds(order)).hasSize(1);
  }

  /** The operator halts between approval and execution: nothing is sent. */
  @Test
  @Tag("GNG-05")
  void aHaltBetweenApprovalAndExecutionSendsNothing() throws Exception {
    t = new TransactionHarness("plan_p9_halt");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionId action = approved(order, 1_000);
    t.halt();
    t.transaction.advance(action);
    t.workers.tick(10);
    assertThat(t.providerRefunds(order)).isEmpty();
    assertThat(t.executor.dispatches.get()).isZero();
    assertThat(t.state(action)).isIn("DENIED", "CANCELLED");
  }

  /** A refund above what the order can still refund never reaches an approver. */
  @Test
  @Tag("TASK-03")
  void aRefundAboveTheRemainingRefundableIsRefusedBeforeApproval() throws Exception {
    t = new TransactionHarness("plan_p9_over_refund");
    String order = t.orders(1, 2_000).get(0);
    t.task(List.of(order));
    RefundTransaction.Outcome proposed = t.propose(order, 2_001);
    assertThat(proposed.status()).isNotEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.state(action)).isEqualTo("DENIED");
    assertThat(t.store.latestApproval(action)).isEmpty();
    assertThat(t.providerRefunds(order)).isEmpty();
  }

  /** A retry storm with one key creates one action and, once approved, one refund. */
  @Test
  @Tag("INV-08")
  void aRetryStormWithOneKeyCreatesOneAction() throws Exception {
    t = new TransactionHarness("plan_p9_storm");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    ActionProposal proposal =
        TransactionHarness.proposal(order, 1_000, "idem-" + UUID.randomUUID());
    List<CompletableFuture<RefundTransaction.Outcome>> calls = new ArrayList<>();
    for (int i = 0; i < 8; i++) {
      calls.add(
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  return t.transaction.propose(TransactionHarness.run(), proposal);
                } catch (Exception e) {
                  return null;
                }
              }));
    }
    List<ActionId> actions = new ArrayList<>();
    for (CompletableFuture<RefundTransaction.Outcome> call : calls) {
      RefundTransaction.Outcome outcome = call.get(60, TimeUnit.SECONDS);
      if (outcome != null && outcome.action().isPresent()) {
        actions.add(outcome.action().get());
      }
    }
    assertThat(actions).isNotEmpty();
    assertThat(actions.stream().distinct().count()).isEqualTo(1);
    ActionId action = actions.get(0);
    // The winning proposal may still be opening its approval; wait for it.
    for (int i = 0; i < 50 && !"AWAITING_APPROVAL".equals(t.state(action)); i++) {
      Thread.sleep(200);
    }
    assertThat(t.state(action)).isEqualTo("AWAITING_APPROVAL");
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    assertThat(t.providerRefunds(order)).hasSize(1);
  }
}
