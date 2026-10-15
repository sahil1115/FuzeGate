package dev.fuzegate.identity;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.interfaces.ECPublicKey;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Strict verifier for one {@link TokenProfile} against one pinned {@link TrustRoot}.
 *
 * <p>Checks, in order: size; compact JWS syntax; algorithm exactly ES256 (no {@code none}, no HMAC,
 * no RSA, so no key-confusion); only the {@code alg}, {@code typ} and {@code kid} header parameters
 * (no embedded or remote keys, no {@code crit}); exact JOSE type; key id pinned in the trust root;
 * signature; only expected claims; exact issuer; exactly one audience equal to the profile's;
 * subject and token id present; {@code exp} and {@code iat} present, not expired, not issued in the
 * future, and a lifetime no longer than the profile allows. Revocation is a separate hook applied
 * by the caller after verification.
 */
@SuppressWarnings(
    "JavaUtilDate") // Nimbus exposes claim times as java.util.Date; converted at once.
public final class TokenVerifier {

  static final int MAX_TOKEN_CHARS = 4_096;
  static final int MAX_CLAIM_CHARS = 128;
  private static final int MIN_TOKEN_ID_CHARS = 16;

  private static final Set<String> ALLOWED_HEADER_PARAMS = Set.of("alg", "typ", "kid");
  private static final Set<String> REGISTERED_CLAIMS =
      Set.of("iss", "sub", "aud", "exp", "nbf", "iat", "jti");

  private final TokenProfile profile;
  private final TrustRoot trustRoot;
  private final Set<String> customClaims;

  /**
   * @param profile expected issuer, audience, type and lifetime
   * @param trustRoot pinned verification keys for that issuer
   * @param customClaims FuzeGate string claims this profile carries; any other claim is rejected
   */
  public TokenVerifier(TokenProfile profile, TrustRoot trustRoot, Set<String> customClaims) {
    this.profile = Objects.requireNonNull(profile, "profile");
    this.trustRoot = Objects.requireNonNull(trustRoot, "trustRoot");
    this.customClaims = Set.copyOf(customClaims);
    for (String name : this.customClaims) {
      if (REGISTERED_CLAIMS.contains(name) || !name.startsWith("fg_")) {
        throw new IllegalArgumentException("custom claims must be fg_* names");
      }
    }
  }

  public TokenProfile profile() {
    return profile;
  }

  /** Verifies a compact JWS; throws {@link IdentityRejectedException} on any failure. */
  public VerifiedToken verify(String compact, Instant now) {
    if (compact == null || compact.isBlank()) {
      throw reject(Rejection.MISSING_CREDENTIAL);
    }
    if (compact.length() > MAX_TOKEN_CHARS) {
      throw reject(Rejection.MALFORMED);
    }
    SignedJWT jwt;
    try {
      jwt = SignedJWT.parse(compact);
    } catch (ParseException e) {
      throw reject(Rejection.MALFORMED);
    }
    JWSHeader header = jwt.getHeader();
    if (!JWSAlgorithm.ES256.equals(header.getAlgorithm())) {
      throw reject(Rejection.UNSUPPORTED_ALGORITHM);
    }
    if (!ALLOWED_HEADER_PARAMS.containsAll(header.getIncludedParams())) {
      throw reject(Rejection.FORBIDDEN_HEADER);
    }
    if (header.getType() == null || !profile.type().equals(header.getType().getType())) {
      throw reject(Rejection.WRONG_TYPE);
    }
    String keyId = header.getKeyID();
    ECPublicKey key =
        trustRoot.key(keyId == null ? "" : keyId).orElseThrow(() -> reject(Rejection.UNKNOWN_KEY));
    try {
      if (!jwt.verify(new ECDSAVerifier(key))) {
        throw reject(Rejection.BAD_SIGNATURE);
      }
    } catch (JOSEException e) {
      throw reject(Rejection.BAD_SIGNATURE);
    }

    JWTClaimsSet claims;
    try {
      claims = jwt.getJWTClaimsSet();
    } catch (ParseException e) {
      throw reject(Rejection.MALFORMED);
    }
    for (String name : claims.getClaims().keySet()) {
      if (!REGISTERED_CLAIMS.contains(name) && !customClaims.contains(name)) {
        throw reject(Rejection.INVALID_CLAIM);
      }
    }
    if (!profile.issuer().equals(claims.getIssuer())) {
      throw reject(Rejection.WRONG_ISSUER);
    }
    List<String> audience = claims.getAudience();
    if (audience == null || audience.size() != 1 || !profile.audience().equals(audience.get(0))) {
      throw reject(Rejection.WRONG_AUDIENCE);
    }
    String subject = boundedString(claims.getSubject());
    String tokenId = boundedString(claims.getJWTID());
    if (tokenId.length() < MIN_TOKEN_ID_CHARS) {
      throw reject(Rejection.INVALID_CLAIM);
    }

    Instant issuedAt = required(claims.getIssueTime());
    Instant expiresAt = required(claims.getExpirationTime());
    Duration skew = profile.clockSkew();
    if (!expiresAt.isAfter(issuedAt)) {
      throw reject(Rejection.INVALID_CLAIM);
    }
    if (!now.isBefore(expiresAt.plus(skew))) {
      throw reject(Rejection.EXPIRED);
    }
    if (issuedAt.isAfter(now.plus(skew))) {
      throw reject(Rejection.NOT_YET_VALID);
    }
    Date notBefore = claims.getNotBeforeTime();
    if (notBefore != null && notBefore.toInstant().isAfter(now.plus(skew))) {
      throw reject(Rejection.NOT_YET_VALID);
    }
    if (Duration.between(issuedAt, expiresAt).compareTo(profile.maxLifetime()) > 0) {
      throw reject(Rejection.LIFETIME_TOO_LONG);
    }

    Map<String, String> custom = new HashMap<>();
    for (String name : customClaims) {
      if (claims.getClaim(name) == null) {
        continue;
      }
      try {
        custom.put(name, boundedString(claims.getStringClaim(name)));
      } catch (ParseException e) {
        throw reject(Rejection.INVALID_CLAIM);
      }
    }
    return new VerifiedToken(
        claims.getIssuer(),
        subject,
        audience.get(0),
        tokenId,
        keyId,
        issuedAt,
        expiresAt,
        Optional.ofNullable(notBefore).map(Date::toInstant),
        custom);
  }

  private static Instant required(Date value) {
    if (value == null) {
      throw reject(Rejection.MISSING_CLAIM);
    }
    return value.toInstant();
  }

  private static String boundedString(String value) {
    if (value == null) {
      throw reject(Rejection.MISSING_CLAIM);
    }
    if (value.isEmpty() || value.length() > MAX_CLAIM_CHARS || !isPrintableAscii(value)) {
      throw reject(Rejection.INVALID_CLAIM);
    }
    return value;
  }

  private static boolean isPrintableAscii(String value) {
    return value.chars().allMatch(c -> c > 0x20 && c < 0x7f);
  }

  private static IdentityRejectedException reject(Rejection rejection) {
    return new IdentityRejectedException(rejection);
  }
}
