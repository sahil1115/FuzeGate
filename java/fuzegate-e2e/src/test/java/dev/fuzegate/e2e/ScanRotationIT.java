package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.ActionId;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Plan PHASE 4 (FG-005): an approved refund behind more pending approvals than one scan page is
 * still reached, because successive ticks rotate through every waiting action.
 */
@Tag("FS-08")
@Tag("AT-PLAN-04")
class ScanRotationIT {

  private TransactionHarness t;

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      t.close();
    }
  }

  @Test
  void anApprovedRefundBehindAFullPageOfPendingOnesIsReached() throws Exception {
    t = new TransactionHarness("plan_p4_rotation");
    List<String> orders = t.orders(4, 10_000);
    t.task(orders);

    // Three older pending approvals nobody decides.
    for (int i = 0; i < 3; i++) {
      ActionId pending = t.propose(orders.get(i), 500).action().orElseThrow();
      assertThat(t.state(pending)).isEqualTo("AWAITING_APPROVAL");
    }
    // A newer one that is approved.
    ActionId approved = t.propose(orders.get(3), 500).action().orElseThrow();
    assertThat(t.approve(approved).statusCode()).isEqualTo(200);

    // A page of two: without rotation the fourth action is never read.
    for (int i = 0; i < 4 && !"SUCCEEDED".equals(t.state(approved)); i++) {
      t.workers.tick(2);
    }
    assertThat(t.state(approved)).isEqualTo("SUCCEEDED");
    assertThat(t.providerRefunds(orders.get(3))).hasSize(1);
    for (int i = 0; i < 3; i++) {
      assertThat(t.providerRefunds(orders.get(i))).isEmpty();
    }
  }
}
