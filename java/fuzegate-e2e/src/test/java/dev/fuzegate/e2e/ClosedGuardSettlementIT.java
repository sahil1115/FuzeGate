package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.action.BrokerWorkers;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.contracts.model.ActionId;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Plan PHASE 3 (FG-004): with the dispatch guard closed the broker tick starts nothing new but
 * still settles work that already happened.
 */
@Tag("FS-08")
@Tag("AT-PLAN-03")
class ClosedGuardSettlementIT {

  private TransactionHarness t;

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      t.close();
    }
  }

  @Test
  void aClosedGuardStillSettlesButStartsNothing() throws Exception {
    t = new TransactionHarness("plan_p3_closed");
    List<String> orders = t.orders(2, 10_000);
    t.task(orders);

    ActionId done = t.propose(orders.get(0), 1_000).action().orElseThrow();
    assertThat(t.approve(done).statusCode()).isEqualTo(200);
    assertThat(t.transaction.advance(done)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.state(done)).isEqualTo("SUCCEEDED");

    ActionId waiting = t.propose(orders.get(1), 1_000).action().orElseThrow();
    assertThat(t.approve(waiting).statusCode()).isEqualTo(200);
    int dispatches = t.executor.dispatches.get();

    BrokerWorkers closed =
        new BrokerWorkers(t.transaction, t.stale, t.reconciler, t.settlement, t.store, () -> false);
    assertThat(closed.tick(10)).as("a closed guard is reported").isFalse();

    assertThat(t.reservation(done)).as("settled while closed").isEqualTo("SETTLED");
    assertThat(t.state(waiting)).as("nothing new started").isEqualTo("AWAITING_APPROVAL");
    assertThat(t.executor.dispatches.get()).isEqualTo(dispatches);
    assertThat(t.providerRefunds(orders.get(1))).isEmpty();
  }
}
