package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.contracts.model.ActionId;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Plan PHASE 2 (FG-003): an action whose continuation throws does not stop the rest of the broker
 * tick. The settled refund is the proof that later steps still ran.
 */
@Tag("FS-08")
@Tag("AT-PLAN-02")
class WorkerIsolationIT {

  private TransactionHarness t;

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      t.close();
    }
  }

  @Test
  void aFailingActionDoesNotStopSettlementOfAnother() throws Exception {
    t = new TransactionHarness("plan_p2_isolation");
    List<String> orders = t.orders(2, 10_000);
    t.task(orders);

    // A finished refund that still has to be settled.
    ActionId done = t.propose(orders.get(0), 1_000).action().orElseThrow();
    assertThat(t.approve(done).statusCode()).isEqualTo(200);
    assertThat(t.transaction.advance(done)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.state(done)).isEqualTo("SUCCEEDED");
    assertThat(t.reservation(done)).isEqualTo("HELD");

    // An approved refund whose continuation throws on every attempt.
    ActionId poisoned = t.propose(orders.get(1), 1_000).action().orElseThrow();
    assertThat(t.approve(poisoned).statusCode()).isEqualTo(200);
    t.executor.beforeResolve =
        n -> {
          throw new IllegalStateException("plan-p2 injected fault");
        };

    assertThat(t.workers.tick(10)).as("a failed action is reported").isFalse();
    assertThat(t.reservation(done)).as("settlement still ran").isEqualTo("SETTLED");
    assertThat(t.state(poisoned)).isEqualTo("AWAITING_APPROVAL");
    assertThat(t.providerRefunds(orders.get(1))).isEmpty();

    // Once the fault is gone the same action continues normally.
    t.executor.beforeResolve = n -> {};
    assertThat(t.workers.tick(10)).isTrue();
    assertThat(t.state(poisoned)).isEqualTo("SUCCEEDED");
    assertThat(t.providerRefunds(orders.get(1))).hasSize(1);
  }
}
