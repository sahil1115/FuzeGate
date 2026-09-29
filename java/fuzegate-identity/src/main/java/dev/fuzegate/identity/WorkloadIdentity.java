package dev.fuzegate.identity;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import java.time.Instant;
import java.util.Set;

/**
 * The identity a verified workload token asserts: which workload, for which tenant and run. These
 * values are still only claims of the issuer; the broker accepts them only when they match the
 * trusted workload and run registry (ADR-0002, AT-ROOT-03).
 *
 * @param workload workload ({@code sub})
 * @param tenant tenant ({@code fg_tenant})
 * @param run run ({@code fg_run})
 * @param tokenId token id for revocation
 * @param expiresAt token expiry
 */
public record WorkloadIdentity(
    WorkloadId workload, TenantId tenant, RunId run, String tokenId, Instant expiresAt) {

  public static final String CLAIM_TENANT = "fg_tenant";
  public static final String CLAIM_RUN = "fg_run";

  /** Custom claims a workload token carries; anything else is rejected by the verifier. */
  public static final Set<String> CLAIMS = Set.of(CLAIM_TENANT, CLAIM_RUN);

  /** Interprets a verified workload token; malformed identifiers reject the identity. */
  public static WorkloadIdentity from(VerifiedToken token) {
    try {
      return new WorkloadIdentity(
          new WorkloadId(token.subject()),
          new TenantId(token.requiredClaim(CLAIM_TENANT)),
          new RunId(token.requiredClaim(CLAIM_RUN)),
          token.tokenId(),
          token.expiresAt());
    } catch (ContractViolation e) {
      throw new IdentityRejectedException(Rejection.INVALID_CLAIM);
    }
  }
}
