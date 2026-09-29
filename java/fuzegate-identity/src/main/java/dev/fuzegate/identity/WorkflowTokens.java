package dev.fuzegate.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

/**
 * Trusted-workflow tokens for the control plane (Phase 7). A workflow (for example a ticketing
 * integration) is a service identity, not a human: its token is short-lived, names the workflow as
 * subject and its tenant in {@code fg_tenant}, is bound to the SHA-256 of the exact request body
 * ({@code fg_body}) and is accepted once. The control plane additionally requires the workflow to
 * be registered for the template it instantiates.
 */
public final class WorkflowTokens {

  public static final String CLAIM_TENANT = "fg_tenant";
  public static final String CLAIM_BODY = "fg_body";
  public static final Set<String> CLAIMS = Set.of(CLAIM_TENANT, CLAIM_BODY);
  public static final Duration TTL = Duration.ofSeconds(60);

  /**
   * A verified workflow caller.
   *
   * @param workflowId workflow (token subject)
   * @param tenant tenant claim from the pinned workflow issuer
   */
  public record Workflow(String workflowId, String tenant) {}

  private WorkflowTokens() {}

  public static String issue(
      TokenIssuer issuer, String workflowId, String tenant, byte[] body, Instant now) {
    return issuer.issue(
        TokenProfile.controlWorkflow(issuer.issuer()),
        workflowId,
        TTL,
        Map.of(CLAIM_TENANT, tenant, CLAIM_BODY, ServiceTokens.bodyDigest(body)),
        now);
  }

  /** Verifies a workflow token for this exact body; throws on any failure or reuse. */
  public static Workflow verify(
      TokenVerifier verifier, ReplayGuard replayGuard, String token, byte[] body, Instant now) {
    VerifiedToken verified = verifier.verify(token, now);
    String expected = ServiceTokens.bodyDigest(body);
    String presented = verified.requiredClaim(CLAIM_BODY);
    if (!MessageDigest.isEqual(
        expected.getBytes(StandardCharsets.US_ASCII),
        presented.getBytes(StandardCharsets.US_ASCII))) {
      throw new IdentityRejectedException(Rejection.BINDING_MISMATCH);
    }
    String tenant = verified.requiredClaim(CLAIM_TENANT);
    if (!replayGuard.firstUse(verified.tokenId(), verified.expiresAt(), now)) {
      throw new IdentityRejectedException(Rejection.REVOKED);
    }
    return new Workflow(verified.subject(), tenant);
  }
}
