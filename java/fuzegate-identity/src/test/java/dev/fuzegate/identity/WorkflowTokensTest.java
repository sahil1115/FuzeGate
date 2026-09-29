package dev.fuzegate.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.jwk.ECKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Trusted-workflow tokens for the control plane: audience, body binding and single use. */
class WorkflowTokensTest {

  private static final Instant NOW = Instant.parse("2026-09-25T10:00:00Z");
  private static final ECKey KEY = SigningKeys.generate("wf-k1");
  private static final TokenIssuer ISSUER = new TokenIssuer(KEY, "https://workflows.test");
  private static final TokenVerifier VERIFIER =
      new TokenVerifier(
          TokenProfile.controlWorkflow("https://workflows.test"),
          TrustRoot.parse(SigningKeys.publicJwkSet(KEY)),
          WorkflowTokens.CLAIMS);

  @Test
  void aWorkflowTokenIsBoundToItsBodyAndAcceptedOnce() {
    byte[] body = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
    String token = WorkflowTokens.issue(ISSUER, "wf-ticket-triage", "tenant-acme", body, NOW);
    ReplayGuard guard = new ReplayGuard(10, Duration.ofSeconds(30));
    WorkflowTokens.Workflow workflow = WorkflowTokens.verify(VERIFIER, guard, token, body, NOW);
    assertThat(workflow).isEqualTo(new WorkflowTokens.Workflow("wf-ticket-triage", "tenant-acme"));
    assertThatThrownBy(() -> WorkflowTokens.verify(VERIFIER, guard, token, body, NOW))
        .isInstanceOf(IdentityRejectedException.class);
    String other = WorkflowTokens.issue(ISSUER, "wf-ticket-triage", "tenant-acme", body, NOW);
    assertThatThrownBy(
            () ->
                WorkflowTokens.verify(
                    VERIFIER,
                    new ReplayGuard(10, Duration.ofSeconds(30)),
                    other,
                    "{\"a\":2}".getBytes(StandardCharsets.UTF_8),
                    NOW))
        .isInstanceOf(IdentityRejectedException.class);
  }

  @Test
  void aWorkloadOrServiceTokenIsNotAWorkflowToken() {
    byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
    TokenIssuer workloadIssuer = new TokenIssuer(KEY, "https://workflows.test");
    String workload =
        workloadIssuer.issue(
            TokenProfile.workload("https://workflows.test"),
            "wl-support-agent",
            Duration.ofMinutes(5),
            Map.of(),
            NOW);
    assertThatThrownBy(
            () ->
                WorkflowTokens.verify(
                    VERIFIER, new ReplayGuard(10, Duration.ofSeconds(30)), workload, body, NOW))
        .isInstanceOf(IdentityRejectedException.class);
    assertThat(WorkflowTokens.CLAIMS).isEqualTo(Set.of("fg_tenant", "fg_body"));
  }
}
