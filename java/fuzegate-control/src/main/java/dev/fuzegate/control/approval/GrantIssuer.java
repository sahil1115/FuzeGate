package dev.fuzegate.control.approval;

import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.control.store.Sql;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.SignedGrant;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/**
 * Issues the short-lived, single-use, signed grant for an approved request (INV-06). It binds the
 * whole approval envelope (tenant, initiating user, workload, run, action digest, resource
 * versions, policy/obligation/risk revision, kill and task generation, maximum effect, executor,
 * tier), the approvers, a random 128-bit nonce and the expiry. The grant is stored for trusted
 * consumers only; it is never returned by any API.
 */
public final class GrantIssuer {

  private final GrantKeys.Signer signer;
  private final Duration ttl;
  private final SecureRandom random;

  public GrantIssuer(GrantKeys.Signer signer, Duration ttl) {
    if (ttl.isNegative() || ttl.isZero() || ttl.compareTo(ApprovalGrant.MAX_LIFETIME) > 0) {
      throw new IllegalArgumentException("grant lifetime must be positive and at most 1 hour");
    }
    this.signer = signer;
    this.ttl = ttl;
    this.random = new SecureRandom();
  }

  /** Signs and stores the grant inside the approving transaction. */
  SignedGrant issue(
      Connection c, String approvalId, ApprovalEnvelope envelope, List<PrincipalId> approvers)
      throws SQLException {
    byte[] nonce = new byte[16];
    random.nextBytes(nonce);
    Instant issuedAt = Sql.now(c);
    ApprovalGrant grant =
        new ApprovalGrant(
            new GrantId("grant-" + UUID.randomUUID()),
            envelope,
            envelope.digest(),
            approvers,
            HexFormat.of().formatHex(nonce),
            issuedAt,
            issuedAt.plus(ttl));
    SignedGrant signed = signer.sign(grant);
    Sql.update(
        c,
        "insert into fuzegate.approval_grants (grant_id, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, lifecycle_generation, envelope_digest,"
            + " payload_digest, expires_at, canonical_body, approval_id, action_digest,"
            + " executor_id, nonce, issued_at, signing_key_id, signature)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        grant.id().value(),
        envelope.actionId().value(),
        envelope.identity().tenant().value(),
        envelope.task().taskId().value(),
        envelope.task().contractVersion(),
        envelope.task().contractDigest().value(),
        envelope.state().taskLifecycleGeneration(),
        grant.envelopeDigest().value(),
        grant.payloadDigest().value(),
        grant.expiresAt(),
        CanonicalJson.bytes(grant.toJson()),
        approvalId,
        envelope.actionDigest().value(),
        envelope.executor().value(),
        grant.nonce(),
        grant.issuedAt(),
        signed.keyId(),
        signed.signature());
    return signed;
  }
}
