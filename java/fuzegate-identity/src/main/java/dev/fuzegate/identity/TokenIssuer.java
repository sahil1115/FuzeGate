package dev.fuzegate.identity;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.Objects;

/**
 * Issues ES256 tokens for one issuer. Trusted services use it for their own service identity (the
 * broker's executor-audience tokens); the development identity tool uses it for synthetic workload
 * identities. The private key is loaded from a local file that only the issuing component mounts.
 */
@SuppressWarnings("JavaUtilDate") // Nimbus takes claim times as java.util.Date.
public final class TokenIssuer {

  private static final SecureRandom RANDOM = new SecureRandom();

  private final ECKey key;
  private final String issuer;

  public TokenIssuer(ECKey key, String issuer) {
    this.key = Objects.requireNonNull(key, "key");
    this.issuer = Objects.requireNonNull(issuer, "issuer");
    if (!key.isPrivate()
        || !Curve.P_256.equals(key.getCurve())
        || key.getKeyID() == null
        || !KeyUse.SIGNATURE.equals(key.getKeyUse())
        || !JWSAlgorithm.ES256.equals(key.getAlgorithm())) {
      throw new IllegalArgumentException(
          "issuer key must be a private EC P-256 key with kid, use=sig and alg=ES256");
    }
  }

  /** Loads a single private signing JWK from a file. The key is never logged. */
  public static TokenIssuer load(Path keyFile, String issuer) {
    try (InputStream in = Files.newInputStream(keyFile)) {
      byte[] bytes = in.readNBytes(TrustRoot.MAX_FILE_BYTES + 1);
      if (bytes.length > TrustRoot.MAX_FILE_BYTES) {
        throw new IllegalArgumentException("signing key file is too large");
      }
      JWK jwk = JWK.parse(new String(bytes, StandardCharsets.UTF_8));
      if (!(jwk instanceof ECKey ec)) {
        throw new IllegalArgumentException("signing key must be an EC key");
      }
      return new TokenIssuer(ec, issuer);
    } catch (IOException e) {
      throw new UncheckedIOException("signing key file could not be read", e);
    } catch (ParseException e) {
      throw new IllegalArgumentException("signing key file is not a valid JWK", e);
    }
  }

  public String issuer() {
    return issuer;
  }

  /**
   * Issues a token.
   *
   * @param profile audience, type and maximum lifetime to respect
   * @param subject subject
   * @param ttl requested lifetime; must not exceed the profile's maximum
   * @param customClaims {@code fg_*} string claims
   * @param now issue time
   */
  public String issue(
      TokenProfile profile,
      String subject,
      Duration ttl,
      Map<String, String> customClaims,
      Instant now) {
    if (!issuer.equals(profile.issuer())) {
      throw new IllegalArgumentException("profile issuer does not match this issuer");
    }
    if (ttl.isNegative() || ttl.isZero() || ttl.compareTo(profile.maxLifetime()) > 0) {
      throw new IllegalArgumentException("ttl must be positive and within the profile maximum");
    }
    JWTClaimsSet.Builder claims =
        new JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject(subject)
            .audience(profile.audience())
            .jwtID(newTokenId())
            .issueTime(Date.from(now))
            .notBeforeTime(Date.from(now))
            .expirationTime(Date.from(now.plus(ttl)));
    customClaims.forEach(
        (name, value) -> {
          if (!name.startsWith("fg_")) {
            throw new IllegalArgumentException("custom claims must be fg_* names");
          }
          claims.claim(name, value);
        });
    return sign(profile.type(), claims.build());
  }

  /** Signs arbitrary claims; used by tests to build deliberately invalid tokens. */
  public String sign(String type, JWTClaimsSet claims) {
    SignedJWT jwt =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType(type))
                .keyID(key.getKeyID())
                .build(),
            claims);
    try {
      jwt.sign(new ECDSASigner(key));
    } catch (JOSEException e) {
      throw new IllegalStateException("token signing failed", e);
    }
    return jwt.serialize();
  }

  static String newTokenId() {
    byte[] bytes = new byte[16];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }
}
