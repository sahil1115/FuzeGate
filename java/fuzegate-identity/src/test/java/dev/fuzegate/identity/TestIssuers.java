package dev.fuzegate.identity;

import com.nimbusds.jose.jwk.ECKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

/** Synthetic issuers for tests. Keys are generated per test run and never persisted. */
public final class TestIssuers {

  public static final String WORKLOAD_ISSUER = "https://workload-issuer.fuzegate.test";
  public static final String SERVICE_ISSUER = "https://service-issuer.fuzegate.test";

  private TestIssuers() {}

  /** A matching issuer and verifier pair for one profile. */
  public record Pair(ECKey key, TokenIssuer issuer, TrustRoot trustRoot, TokenProfile profile) {

    public String workloadToken(String workload, String tenant, String run, Instant now) {
      return issuer.issue(
          profile,
          workload,
          Duration.ofMinutes(5),
          Map.of(WorkloadIdentity.CLAIM_TENANT, tenant, WorkloadIdentity.CLAIM_RUN, run),
          now);
    }
  }

  public static Pair workload(String keyId) {
    return pair(keyId, TokenProfile.workload(WORKLOAD_ISSUER), WORKLOAD_ISSUER);
  }

  public static Pair executorService(String keyId) {
    return pair(keyId, TokenProfile.executorService(SERVICE_ISSUER), SERVICE_ISSUER);
  }

  private static Pair pair(String keyId, TokenProfile profile, String issuer) {
    ECKey key = SigningKeys.generate(keyId);
    return new Pair(
        key, new TokenIssuer(key, issuer), TrustRoot.parse(SigningKeys.publicJwkSet(key)), profile);
  }
}
