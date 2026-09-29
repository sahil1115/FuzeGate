package dev.fuzegate.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Human operator tokens for the supervisor's independent kill path (Phase 11, ADR-0016). A token
 * identifies an operator ({@code sub} under a pinned operator issuer) and is bound to one request:
 * its method and path ({@code fg_request}) and the SHA-256 of its exact body ({@code fg_body}). It
 * is single use and lives at most {@link TokenProfile#OPERATOR_MAX_LIFETIME}. What an operator may
 * do comes from the supervisor's own operator registry, never from the token.
 *
 * <p>The development operator issuer is a local signing key (like the workload and service
 * issuers). A production deployment verifies the enterprise IdP with MFA instead (H-6, BLOCKED).
 */
public final class OperatorTokens {

  public static final String CLAIM_REQUEST = "fg_request";
  public static final Set<String> CLAIMS = Set.of(ServiceTokens.CLAIM_BODY, CLAIM_REQUEST);
  public static final Duration TTL = Duration.ofMinutes(2);

  private static final Pattern SUBJECT = Pattern.compile("[\\x21-\\x7e]{1,128}");

  /** Method and path, as a claim value (printable ASCII, no spaces, at most 128 characters). */
  private static final Pattern REQUEST = Pattern.compile("(GET|POST):/[A-Za-z0-9/._-]{1,120}");

  private OperatorTokens() {}

  /** The request binding of a method and path. */
  public static String request(String method, String path) {
    String value = method + ":" + path;
    if (!REQUEST.matcher(value).matches()) {
      throw new IllegalArgumentException("operator request binding");
    }
    return value;
  }

  /** An operator token for exactly this request. */
  public static String issue(
      TokenIssuer issuer, String subject, String method, String path, byte[] body, Instant now) {
    if (!SUBJECT.matcher(subject).matches()) {
      throw new IllegalArgumentException("operator subject");
    }
    return issuer.issue(
        TokenProfile.operator(issuer.issuer()),
        subject,
        TTL,
        Map.of(
            ServiceTokens.CLAIM_BODY,
            ServiceTokens.bodyDigest(body),
            CLAIM_REQUEST,
            request(method, path)),
        now);
  }

  /**
   * Verifies an operator token for this exact request and returns it; throws {@link
   * IdentityRejectedException} otherwise. Checks the profile (issuer, audience, type, lifetime,
   * signature), the request and body binding, and single use.
   */
  public static VerifiedToken verify(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      String token,
      String method,
      String path,
      byte[] body,
      Instant now) {
    VerifiedToken verified = verifier.verify(token, now);
    if (!SUBJECT.matcher(verified.subject()).matches()) {
      throw new IdentityRejectedException(Rejection.UNKNOWN_SUBJECT);
    }
    String expectedRequest;
    try {
      expectedRequest = request(method, path);
    } catch (IllegalArgumentException e) {
      throw new IdentityRejectedException(Rejection.BINDING_MISMATCH);
    }
    if (!equal(expectedRequest, verified.requiredClaim(CLAIM_REQUEST))
        || !equal(
            ServiceTokens.bodyDigest(body), verified.requiredClaim(ServiceTokens.CLAIM_BODY))) {
      throw new IdentityRejectedException(Rejection.BINDING_MISMATCH);
    }
    if (!replayGuard.firstUse(verified.tokenId(), verified.expiresAt(), now)) {
      throw new IdentityRejectedException(Rejection.REVOKED);
    }
    return verified;
  }

  private static boolean equal(String a, String b) {
    return MessageDigest.isEqual(
        a.getBytes(StandardCharsets.US_ASCII), b.getBytes(StandardCharsets.US_ASCII));
  }
}
