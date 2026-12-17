package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.executor.dispatch.DispatchGateway;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import java.time.Clock;
import java.util.List;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Plan PHASE 1 (FG-002): a committed order whose dispatch request was lost is dispatched by the
 * executor's outbox worker tick, exactly once, and only while the dispatch guard is open.
 */
@Tag("INV-08")
@Tag("AT-PLAN-01")
class OutboxWorkerIT {

  private TransactionHarness t;

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      t.close();
    }
  }

  private DispatchGateway gateway(BooleanSupplier permit) {
    ECKey key = SigningKeys.generate("svc-plan-p1");
    return DispatchGateway.of(
        new TokenVerifier(
            TokenProfile.executorService(TransactionHarness.BROKER_ISSUER),
            TrustRoot.parse(SigningKeys.publicJwkSet(key)),
            ServiceTokens.CLAIMS),
        new ReplayGuard(10_000, TokenProfile.DEFAULT_CLOCK_SKEW),
        t.executor.dispatcher,
        permit,
        Clock.systemUTC());
  }

  @Test
  void aLostDispatchRequestIsDispatchedOnceByTheOutboxTick() throws Exception {
    t = new TransactionHarness("plan_p1_outbox");
    String order = t.orders(1, 10_000).get(0);
    t.task(List.of(order));
    RefundTransaction.Outcome proposed = t.propose(order, 1_500);
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);

    // The one inline dispatch request is lost.
    t.executor.dispatchDown = true;
    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    t.executor.dispatchDown = false;
    assertThat(t.state(action)).isEqualTo("INTENT_COMMITTED");
    assertThat(t.providerRefunds(order)).isEmpty();

    // A closed guard dispatches nothing.
    assertThat(gateway(() -> false).dispatchDue(10)).isZero();
    assertThat(t.state(action)).isEqualTo("INTENT_COMMITTED");
    assertThat(t.providerRefunds(order)).isEmpty();

    // The outbox tick dispatches it once; a second tick finds nothing.
    DispatchGateway open = gateway(() -> true);
    assertThat(open.dispatchDue(10)).isEqualTo(1);
    assertThat(t.state(action)).isEqualTo("SUCCEEDED");
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(open.dispatchDue(10)).isZero();
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.outboxEntries(action)).isEqualTo(1);
  }
}
