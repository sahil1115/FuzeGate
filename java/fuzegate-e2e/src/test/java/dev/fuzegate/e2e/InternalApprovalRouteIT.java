package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenProfile;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 10: the control plane's internal approval-request route accepts only the broker's service
 * token for the control audience, bound to the exact body and used once. Human, workload,
 * wrong-audience, wrong-body and replayed tokens are refused before the body is parsed. The route
 * returns an approval request id only, never a grant.
 */
@Tag("AT-ID-01")
@Tag("AT-MED-01")
class InternalApprovalRouteIT {

  private static final String PATH = "/internal/v1/approval-requests";

  private TransactionHarness t;

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      t.close();
    }
  }

  private HttpResponse<String> post(byte[] body, String token) {
    return t.control.service.post(
        PATH, body, token == null ? Map.of() : Map.of("Authorization", "Bearer " + token));
  }

  @Test
  void onlyAFreshBodyBoundBrokerTokenForTheControlAudienceIsAccepted() throws Exception {
    t = new TransactionHarness("p10_route");
    byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
    Instant now = Instant.now();

    assertThat(post(body, null).statusCode()).isEqualTo(401);
    assertThat(post(body, t.control.alice()).statusCode()).as("human token").isEqualTo(401);
    assertThat(
            post(
                    body,
                    t.h.world.p.workloadIssuer.issue(
                        TokenProfile.workload(Pipeline.WORKLOAD_ISSUER),
                        "wl-support-agent",
                        java.time.Duration.ofMinutes(1),
                        Map.of(),
                        now))
                .statusCode())
        .as("workload token")
        .isEqualTo(401);
    assertThat(post(body, ServiceTokens.issue(t.brokerService, body, now)).statusCode())
        .as("broker token for the executor audience")
        .isEqualTo(401);
    TokenProfile control = TokenProfile.controlService(TransactionHarness.BROKER_ISSUER);
    String otherBody =
        ServiceTokens.issue(
            t.brokerService, control, "{\"x\":1}".getBytes(StandardCharsets.UTF_8), now);
    assertThat(post(body, otherBody).statusCode()).as("token for another body").isEqualTo(401);

    String genuine = ServiceTokens.issue(t.brokerService, control, body, now);
    HttpResponse<String> accepted = post(body, genuine);
    assertThat(accepted.statusCode()).as("authenticated, then strictly parsed").isEqualTo(400);
    assertThat(accepted.body()).contains("MALFORMED_REQUEST").doesNotContain("grant");
    assertThat(post(body, genuine).statusCode()).as("replayed token").isEqualTo(401);
  }
}
