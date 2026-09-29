package dev.fuzegate.broker.identity;

import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.Rejection;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.VerifiedToken;
import dev.fuzegate.identity.WorkloadIdentity;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Authenticates an agent workload: a strictly verified workload token (pinned issuer and keys,
 * ES256 only, broker audience, short expiry), then the revocation hooks, then the trusted registry.
 * The token's tenant and run claims are accepted only when the registry agrees; the initiating
 * principal and environment are taken from the registry alone.
 *
 * <p>Revocation hooks: an individually revoked token id, a revoked workload, or a run that is no
 * longer ACTIVE or is outside its window each reject the identity on the next request.
 */
public final class WorkloadAuthenticator {

  private final TokenVerifier verifier;
  private final JdbcTemplate jdbc;

  public WorkloadAuthenticator(TokenVerifier verifier, JdbcTemplate jdbc) {
    this.verifier = verifier;
    this.jdbc = jdbc;
  }

  public AuthenticatedRun authenticate(String bearerToken, Instant now) {
    VerifiedToken token = verifier.verify(bearerToken, now);
    WorkloadIdentity identity = WorkloadIdentity.from(token);

    Integer revoked =
        jdbc.queryForObject(
            "select count(*) from fuzegate.revoked_tokens where token_id = ?",
            Integer.class,
            identity.tokenId());
    if (revoked == null || revoked != 0) {
      throw new IdentityRejectedException(Rejection.REVOKED);
    }

    List<Map<String, Object>> workloads =
        jdbc.queryForList(
            "select tenant_id, status from fuzegate.workloads where workload_id = ?",
            identity.workload().value());
    if (workloads.isEmpty()) {
      throw new IdentityRejectedException(Rejection.UNKNOWN_SUBJECT);
    }
    Map<String, Object> workload = workloads.get(0);
    if (!"ACTIVE".equals(workload.get("status"))) {
      throw new IdentityRejectedException(Rejection.REVOKED);
    }
    if (!identity.tenant().value().equals(workload.get("tenant_id"))) {
      throw new IdentityRejectedException(Rejection.BINDING_MISMATCH);
    }

    List<Map<String, Object>> runs =
        jdbc.queryForList(
            "select tenant_id, workload_id, initiating_principal, environment, status,"
                + " started_at, expires_at from fuzegate.runs where run_id = ?",
            identity.run().value());
    if (runs.isEmpty()) {
      throw new IdentityRejectedException(Rejection.BINDING_MISMATCH);
    }
    Map<String, Object> run = runs.get(0);
    if (!identity.tenant().value().equals(run.get("tenant_id"))
        || !identity.workload().value().equals(run.get("workload_id"))) {
      throw new IdentityRejectedException(Rejection.BINDING_MISMATCH);
    }
    Instant startedAt = ((Timestamp) run.get("started_at")).toInstant();
    Instant expiresAt = ((Timestamp) run.get("expires_at")).toInstant();
    if (!"ACTIVE".equals(run.get("status"))
        || now.isBefore(startedAt)
        || !now.isBefore(expiresAt)) {
      throw new IdentityRejectedException(Rejection.REVOKED);
    }
    return new AuthenticatedRun(
        identity.tenant(),
        identity.workload(),
        identity.run(),
        new PrincipalId((String) run.get("initiating_principal")),
        Environment.valueOf((String) run.get("environment")));
  }
}
