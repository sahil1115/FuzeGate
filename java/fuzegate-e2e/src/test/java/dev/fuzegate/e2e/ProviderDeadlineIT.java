package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 10, synthetic provider (TEST FIXTURE): a refund request that reaches execution after its
 * Request-Deadline has no effect, and a malformed deadline is refused. Reconciliation relies on
 * this to treat an absent refund as conclusive only after the send window.
 */
@Tag("AT-RECON-01")
class ProviderDeadlineIT {

  @Test
  void aLateOrMalformedDeadlineHasNoEffect() throws Exception {
    B2World world = new B2World("p10_deadline", B2World.onlyBinding(Map.of()));
    Pipeline p = world.p;
    String order = world.orders(1, 10_000).get(0);
    String payment = "pay-b2-" + order.substring("order-b2-".length());
    String path =
        "/provider/v1/tenants/"
            + B2World.TENANT
            + "/orders/"
            + order
            + "/refunds?customers="
            + B2World.CUSTOMER_A
            + "&amount_minor=1000&currency=USD&payment_id="
            + payment;
    Map<String, String> headers =
        Map.of(
            "Authorization",
            "Bearer " + p.executorProviderKey,
            "Idempotency-Key",
            "key-" + UUID.randomUUID(),
            "If-Match",
            "\"v1\"",
            "Request-Deadline",
            Instant.now().minusSeconds(1).toString());
    HttpResponse<String> late = p.provider.post(path, new byte[0], headers);
    assertThat(late.statusCode()).isEqualTo(409);
    assertThat(late.body()).contains("DEADLINE_EXCEEDED");

    Map<String, String> malformed = new java.util.HashMap<>(headers);
    malformed.put("Idempotency-Key", "key-" + UUID.randomUUID());
    malformed.put("Request-Deadline", "tomorrow");
    assertThat(p.provider.post(path, new byte[0], malformed).statusCode()).isEqualTo(400);
    assertThat(world.providerRefunds(List.of(order))).isEmpty();
  }
}
