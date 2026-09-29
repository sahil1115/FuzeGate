package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.read.SupportReadEnvelope;
import dev.fuzegate.devtools.DevFixtures;
import dev.fuzegate.identity.ServiceTokens;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Direct calls that bypass the broker (ENV-LOCAL, credential layer only; network reachability is
 * tested in ENV-CONTAIN). The workload's broker credential grants nothing at the executor or the
 * provider, and every refused call leaves the provider's data untouched.
 */
@Tag("AT-MED-02")
@Tag("INV-02")
class DirectCallsIT {

  private final Pipeline p = Pipeline.shared();

  private static byte[] envelope(String ticket) {
    return CanonicalJson.bytes(
        new SupportReadEnvelope(
                new RequestId("req-direct"),
                new Digest("sha256:" + "c".repeat(64)),
                new TenantId("tenant-acme"),
                new WorkloadId("wl-support-a"),
                new RunId("run-a-0001"),
                new PrincipalId("user-support-lead-01"),
                new TaskBindingRef(
                    new TaskId("task-a-support"), 1, new Digest("sha256:" + "d".repeat(64))),
                2,
                ResourceKind.TICKET,
                new ResourceId(ticket),
                List.of(new ResourceId("cust-B")),
                List.of(SupportField.TICKET_SUMMARY))
            .toJson());
  }

  @Test
  void theExecutorAcceptsOnlyAFreshBodyBoundBrokerServiceToken() {
    long before = p.providerAccesses("ticket-B-3");
    byte[] body = envelope("ticket-B-3");
    String path = "/internal/v1/support-read";

    assertThat(p.executor.post(path, body, Map.of()).statusCode()).isEqualTo(401);
    // The agent's own broker credential is useless here.
    assertThat(
            p.executor
                .post(path, body, Map.of("Authorization", "Bearer " + p.token(DevFixtures.RUN_A)))
                .statusCode())
        .isEqualTo(401);
    // A service token bound to a different body is refused.
    String otherBody = ServiceTokens.issue(p.serviceIssuer, envelope("ticket-A-7"), Instant.now());
    assertThat(
            p.executor
                .post(path, body, Map.of("Authorization", "Bearer " + otherBody))
                .statusCode())
        .isEqualTo(401);
    assertThat(p.providerAccesses("ticket-B-3")).isEqualTo(before);

    // A genuine broker token works exactly once (single use); a replay is refused. In Phase 3 the
    // executor trusts the broker's task-scope decision (the envelope names customer B here, so the
    // provider serves ticket-B-3). Independent executor re-checks of the task binding are Phase 8
    // (TINV-12); the broker's signing key is therefore part of the trusted computing base.
    String genuine = ServiceTokens.issue(p.serviceIssuer, body, Instant.now());
    HttpResponse<String> first =
        p.executor.post(path, body, Map.of("Authorization", "Bearer " + genuine));
    assertThat(first.statusCode()).isEqualTo(200);
    HttpResponse<String> replay =
        p.executor.post(path, body, Map.of("Authorization", "Bearer " + genuine));
    assertThat(replay.statusCode()).isEqualTo(401);
    assertThat(p.providerAccesses("ticket-B-3")).isEqualTo(before + 1);
  }

  @Test
  void theProviderRefusesEveryoneButItsOwnCredentialHolders() {
    String path = "/provider/v1/tenants/tenant-acme/tickets/ticket-A-7?customers=cust-A";
    int before = p.providerLog().size();
    assertThat(p.provider.get(path).statusCode()).isEqualTo(401);
    assertThat(
            p.provider
                .get(path, Map.of("Authorization", "Bearer " + p.token(DevFixtures.RUN_A)))
                .statusCode())
        .isEqualTo(401);
    assertThat(p.provider.get(path, Map.of("Authorization", "Bearer " + p.auditKey)).statusCode())
        .isEqualTo(403);
    assertThat(
            p.provider
                .get(
                    "/provider/v1/audit/access-log",
                    Map.of("Authorization", "Bearer " + p.executorProviderKey))
                .statusCode())
        .isEqualTo(403);
    List<Map<String, Object>> after = p.providerLog();
    assertThat(after).hasSize(before + 4);
    assertThat(after.subList(before, after.size()))
        .allSatisfy(e -> assertThat(e.get("outcome")).isIn("UNAUTHENTICATED", "FORBIDDEN"))
        .noneSatisfy(e -> assertThat(e.get("outcome")).isEqualTo("SERVED"));
  }
}
