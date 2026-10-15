package dev.fuzegate.identity;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * Claims from a token whose signature, issuer, audience, type and validity were all checked. It
 * exists only as the result of {@link TokenVerifier#verify}; nothing else constructs one from
 * untrusted input.
 *
 * @param issuer verified issuer
 * @param subject verified subject
 * @param audience verified audience
 * @param tokenId token id ({@code jti}), used for revocation
 * @param keyId signing key id
 * @param issuedAt issue time
 * @param expiresAt expiry
 * @param notBefore not-before time, when the token carries one
 * @param stringClaims the FuzeGate-specific string claims ({@code fg_*}) that were present
 */
public record VerifiedToken(
    String issuer,
    String subject,
    String audience,
    String tokenId,
    String keyId,
    Instant issuedAt,
    Instant expiresAt,
    Optional<Instant> notBefore,
    Map<String, String> stringClaims) {

  public VerifiedToken {
    stringClaims = Map.copyOf(stringClaims);
  }

  public Optional<String> claim(String name) {
    return Optional.ofNullable(stringClaims.get(name));
  }

  /** A required claim; a missing claim rejects the identity. */
  public String requiredClaim(String name) {
    return claim(name).orElseThrow(() -> new IdentityRejectedException(Rejection.MISSING_CLAIM));
  }
}
