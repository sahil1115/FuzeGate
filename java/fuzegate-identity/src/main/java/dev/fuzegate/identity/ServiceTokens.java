package dev.fuzegate.identity;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;

/**
 * Broker-to-executor service tokens. Each token is bound to the SHA-256 of the exact request body
 * ({@code fg_body}) and lives at most {@link TokenProfile#SERVICE_MAX_LIFETIME}, so a captured
 * token cannot be replayed with a different request; the executor additionally refuses token id
 * reuse.
 */
public final class ServiceTokens {

  public static final String BROKER_SUBJECT = "fuzegate-broker";

  /** The supervisor's subject on its containment tokens (Phase 11). */
  public static final String SUPERVISOR_SUBJECT = "fuzegate-supervisor";

  public static final String CLAIM_BODY = "fg_body";
  public static final Set<String> CLAIMS = Set.of(CLAIM_BODY);
  public static final Duration TTL = Duration.ofSeconds(60);

  private ServiceTokens() {}

  public static String issue(TokenIssuer issuer, byte[] body, Instant now) {
    return issue(issuer, TokenProfile.executorService(issuer.issuer()), body, now);
  }

  /** A broker service token for another service audience ({@code profile}), bound to the body. */
  public static String issue(TokenIssuer issuer, TokenProfile profile, byte[] body, Instant now) {
    return issue(issuer, profile, BROKER_SUBJECT, body, now);
  }

  /** A service token of {@code subject} for {@code profile}, bound to the body (Phase 11). */
  public static String issue(
      TokenIssuer issuer, TokenProfile profile, String subject, byte[] body, Instant now) {
    return issuer.issue(profile, subject, TTL, Map.of(CLAIM_BODY, bodyDigest(body)), now);
  }

  /**
   * Verifies a service token for the given request body; returns the verified token or throws.
   * Checks subject, body binding and single use in addition to the verifier's checks.
   */
  public static VerifiedToken verify(
      TokenVerifier verifier, ReplayGuard replayGuard, String token, byte[] body, Instant now) {
    return verify(verifier, replayGuard, token, body, now, BROKER_SUBJECT);
  }

  /**
   * As {@link #verify(TokenVerifier, ReplayGuard, String, byte[], Instant)} for {@code subject}.
   */
  public static VerifiedToken verify(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      String token,
      byte[] body,
      Instant now,
      String subject) {
    VerifiedToken verified = verifyBound(verifier, token, body, now, subject);
    if (!replayGuard.firstUse(verified.tokenId(), verified.expiresAt(), now)) {
      throw new IdentityRejectedException(Rejection.REVOKED);
    }
    return verified;
  }

  /**
   * Every check of {@link #verify(TokenVerifier, ReplayGuard, String, byte[], Instant, String)}
   * except single use: the verifier's checks, subject and body binding. The caller must record
   * single use itself (the control plane does so in its database, D-G3-01) before acting on the
   * request.
   */
  public static VerifiedToken verifyBound(
      TokenVerifier verifier, String token, byte[] body, Instant now, String subject) {
    VerifiedToken verified = verifier.verify(token, now);
    if (!subject.equals(verified.subject())) {
      throw new IdentityRejectedException(Rejection.UNKNOWN_SUBJECT);
    }
    String expected = bodyDigest(body);
    String presented = verified.requiredClaim(CLAIM_BODY);
    if (!MessageDigest.isEqual(
        expected.getBytes(java.nio.charset.StandardCharsets.US_ASCII),
        presented.getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
      throw new IdentityRejectedException(Rejection.BINDING_MISMATCH);
    }
    return verified;
  }

  static String bodyDigest(byte[] body) {
    try {
      return "sha256:"
          + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(body));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }
}
