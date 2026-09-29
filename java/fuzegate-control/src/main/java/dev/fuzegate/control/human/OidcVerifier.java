package dev.fuzegate.control.human;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jose.util.Resource;
import com.nimbusds.jose.util.ResourceRetriever;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * OpenID Connect token verification for humans (AT-APPR-07, ADR-0012), built on Nimbus JOSE+JWT.
 *
 * <ol>
 *   <li>Discovery: the provider metadata is fetched from the configured issuer only, its {@code
 *       issuer} must equal the configured issuer exactly, and its {@code jwks_uri} must be https
 *       (plain http only for a loopback development IdP). A token can never point at keys.
 *   <li>Syntax and header: bounded size; a JWS with an allowed asymmetric algorithm ({@code none}
 *       and HMAC are never accepted); type {@code JWT}, {@code at+jwt} or absent; no {@code crit}
 *       and no embedded or remote key parameters.
 *   <li>Signature against the IdP's published keys (cached, rate-limited refresh).
 *   <li>Claims: exact issuer; the configured audience (and {@code azp} when several audiences);
 *       {@code exp} and {@code iat} present and valid, {@code nbf} if present; a bounded printable
 *       {@code sub}; {@code auth_time} present, not in the future and within the maximum age.
 *   <li>MFA: an accepted {@code amr} or {@code acr} value from the IdP profile. The verifier
 *       reports the assurance; each operation decides whether it needs it.
 * </ol>
 */
@SuppressWarnings(
    "JavaUtilDate") // Nimbus exposes claim times as java.util.Date; converted at once.
public final class OidcVerifier {

  static final int MAX_TOKEN_CHARS = 8_192;
  static final int MAX_SUBJECT_CHARS = 128;
  private static final Set<String> FORBIDDEN_HEADER_PARAMS =
      Set.of("jku", "jwk", "x5u", "x5c", "crit");
  private static final int TIMEOUT_MS = 2_000;
  private static final int SIZE_LIMIT = 64 * 1024;

  private final OidcSettings settings;
  private final ResourceRetriever retriever;
  private final Clock clock;
  private final Set<JWSAlgorithm> algorithms;
  private volatile DefaultJWTProcessor<SecurityContext> processor;

  public OidcVerifier(OidcSettings settings, Clock clock) {
    this(settings, new DefaultResourceRetriever(TIMEOUT_MS, TIMEOUT_MS, SIZE_LIMIT), clock);
  }

  OidcVerifier(OidcSettings settings, ResourceRetriever retriever, Clock clock) {
    this.settings = settings;
    this.retriever = retriever;
    this.clock = clock;
    this.algorithms =
        settings.algorithms().stream().map(JWSAlgorithm::parse).collect(Collectors.toSet());
  }

  public OidcSettings settings() {
    return settings;
  }

  /** Verifies a bearer token; throws {@link HumanAuthenticationException} on any failure. */
  public VerifiedHuman verify(String token) {
    if (token == null || token.isBlank()) {
      throw HumanRejection.MISSING_CREDENTIAL.exception();
    }
    if (token.length() > MAX_TOKEN_CHARS) {
      throw HumanRejection.MALFORMED.exception();
    }
    SignedJWT jwt;
    try {
      jwt = SignedJWT.parse(token);
    } catch (ParseException e) {
      throw HumanRejection.MALFORMED.exception();
    }
    JWSHeader header = jwt.getHeader();
    if (!algorithms.contains(header.getAlgorithm())) {
      throw HumanRejection.UNSUPPORTED_ALGORITHM.exception();
    }
    for (String param : header.getIncludedParams()) {
      if (FORBIDDEN_HEADER_PARAMS.contains(param)) {
        throw HumanRejection.FORBIDDEN_HEADER.exception();
      }
    }
    JWTClaimsSet claims;
    try {
      claims = processor().process(jwt, null);
    } catch (BadJOSEException e) {
      throw HumanRejection.BAD_SIGNATURE.exception();
    } catch (JOSEException e) {
      // Key retrieval failures surface here: fail closed, but say the IdP is unavailable.
      throw HumanRejection.IDP_UNAVAILABLE.exception();
    }
    return checkClaims(claims);
  }

  private VerifiedHuman checkClaims(JWTClaimsSet claims) {
    Instant now = clock.instant();
    Duration skew = settings.clockSkew();
    if (!settings.issuer().equals(claims.getIssuer())) {
      throw HumanRejection.WRONG_ISSUER.exception();
    }
    List<String> audience = claims.getAudience();
    if (audience == null || !audience.contains(settings.audience())) {
      throw HumanRejection.WRONG_AUDIENCE.exception();
    }
    if (audience.size() > 1 && !settings.audience().equals(stringClaim(claims, "azp"))) {
      throw HumanRejection.WRONG_AUDIENCE.exception();
    }
    Instant expiresAt = required(claims.getExpirationTime());
    Instant issuedAt = required(claims.getIssueTime());
    if (!now.isBefore(expiresAt.plus(skew))) {
      throw HumanRejection.EXPIRED.exception();
    }
    if (issuedAt.isAfter(now.plus(skew)) || !expiresAt.isAfter(issuedAt)) {
      throw HumanRejection.NOT_YET_VALID.exception();
    }
    Date notBefore = claims.getNotBeforeTime();
    if (notBefore != null && notBefore.toInstant().isAfter(now.plus(skew))) {
      throw HumanRejection.NOT_YET_VALID.exception();
    }
    String subject = claims.getSubject();
    if (subject == null) {
      throw HumanRejection.MISSING_CLAIM.exception();
    }
    if (subject.isEmpty()
        || subject.length() > MAX_SUBJECT_CHARS
        || !subject.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
      throw HumanRejection.INVALID_CLAIM.exception();
    }
    Instant authTime;
    try {
      Date value = claims.getDateClaim("auth_time");
      if (value == null) {
        throw HumanRejection.MISSING_CLAIM.exception();
      }
      authTime = value.toInstant();
    } catch (ParseException e) {
      throw HumanRejection.INVALID_CLAIM.exception();
    }
    if (authTime.isAfter(now.plus(skew))) {
      throw HumanRejection.INVALID_CLAIM.exception();
    }
    if (authTime.plus(settings.maxAuthAge()).plus(skew).isBefore(now)) {
      throw HumanRejection.AUTHENTICATION_STALE.exception();
    }
    return new VerifiedHuman(settings.issuer(), subject, authTime, mfa(claims), expiresAt);
  }

  private MfaAssurance mfa(JWTClaimsSet claims) {
    boolean asserted = false;
    try {
      List<String> amr = claims.getStringListClaim("amr");
      if (amr != null && amr.stream().anyMatch(settings.mfaAmr()::contains)) {
        asserted = true;
      }
      String acr = claims.getStringClaim("acr");
      if (acr != null && settings.mfaAcr().contains(acr)) {
        asserted = true;
      }
    } catch (ParseException e) {
      throw HumanRejection.INVALID_CLAIM.exception();
    }
    if (!asserted) {
      return MfaAssurance.NONE;
    }
    return settings.development() ? MfaAssurance.DEVELOPMENT_SIMULATED : MfaAssurance.IDP_ASSERTED;
  }

  private static String stringClaim(JWTClaimsSet claims, String name) {
    try {
      return claims.getStringClaim(name);
    } catch (ParseException e) {
      throw HumanRejection.INVALID_CLAIM.exception();
    }
  }

  private static Instant required(Date value) {
    if (value == null) {
      throw HumanRejection.MISSING_CLAIM.exception();
    }
    return value.toInstant();
  }

  /** Lazily discovers the IdP; a failed discovery is retried on the next request. */
  private DefaultJWTProcessor<SecurityContext> processor() {
    DefaultJWTProcessor<SecurityContext> current = processor;
    if (current != null) {
      return current;
    }
    synchronized (this) {
      if (processor == null) {
        processor = build(discoverJwksUri());
      }
      return processor;
    }
  }

  private URL discoverJwksUri() {
    String base =
        settings.issuer().endsWith("/")
            ? settings.issuer().substring(0, settings.issuer().length() - 1)
            : settings.issuer();
    Map<String, Object> metadata;
    try {
      Resource resource =
          retriever.retrieveResource(
              URI.create(base + "/.well-known/openid-configuration").toURL());
      metadata = JSONObjectUtils.parse(resource.getContent());
    } catch (IOException | ParseException | IllegalArgumentException e) {
      throw HumanRejection.IDP_UNAVAILABLE.exception();
    }
    if (!settings.issuer().equals(metadata.get("issuer"))) {
      throw HumanRejection.IDP_UNAVAILABLE.exception();
    }
    if (!(metadata.get("jwks_uri") instanceof String jwks)) {
      throw HumanRejection.IDP_UNAVAILABLE.exception();
    }
    URI uri;
    try {
      uri = URI.create(jwks);
    } catch (IllegalArgumentException e) {
      throw HumanRejection.IDP_UNAVAILABLE.exception();
    }
    boolean https = "https".equals(uri.getScheme());
    boolean loopbackHttp =
        "http".equals(uri.getScheme())
            && ("127.0.0.1".equals(uri.getHost()) || "localhost".equals(uri.getHost()));
    if (!https && !(settings.development() && loopbackHttp)) {
      throw HumanRejection.IDP_UNAVAILABLE.exception();
    }
    try {
      return uri.toURL();
    } catch (IOException | IllegalArgumentException e) {
      throw HumanRejection.IDP_UNAVAILABLE.exception();
    }
  }

  private DefaultJWTProcessor<SecurityContext> build(URL jwksUri) {
    JWKSource<SecurityContext> keys =
        JWKSourceBuilder.create(jwksUri, retriever)
            .cache(Duration.ofMinutes(10).toMillis(), Duration.ofSeconds(5).toMillis())
            .rateLimited(Duration.ofSeconds(10).toMillis())
            .retrying(false)
            .build();
    DefaultJWTProcessor<SecurityContext> built = new DefaultJWTProcessor<>();
    built.setJWSKeySelector(new JWSVerificationKeySelector<>(algorithms, keys));
    built.setJWSTypeVerifier(
        new DefaultJOSEObjectTypeVerifier<>(
            JOSEObjectType.JWT, new JOSEObjectType("at+jwt"), null));
    // Claims are checked above with this class's clock and rules.
    built.setJWTClaimsSetVerifier((claims, context) -> {});
    return built;
  }
}
