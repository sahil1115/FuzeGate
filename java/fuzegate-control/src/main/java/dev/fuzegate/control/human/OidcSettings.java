package dev.fuzegate.control.human;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The selected identity provider's verification profile (AT-APPR-07). MFA and freshness are read
 * from the claims the IdP documents: {@code amr} values and/or {@code acr} values that the IdP
 * issues only after multi-factor authentication, and {@code auth_time}. There is no default for
 * either: a profile that names no MFA claim is refused at startup, and a token without {@code
 * auth_time} is refused at every request. A development IdP is labelled as such; what it asserts is
 * recorded as {@link MfaAssurance#DEVELOPMENT_SIMULATED}, never as verified enterprise MFA.
 *
 * @param issuer exact expected {@code iss}, also the discovery base
 * @param audience exact expected audience (the control API's client id or resource)
 * @param algorithms accepted JWS algorithms (asymmetric only)
 * @param mfaAmr {@code amr} values that prove MFA for this IdP (any one suffices)
 * @param mfaAcr {@code acr} values that prove MFA for this IdP (any one suffices)
 * @param maxAuthAge longest time since {@code auth_time} for any decision
 * @param clockSkew tolerance for {@code exp}, {@code nbf}, {@code iat} and {@code auth_time}
 * @param development whether this is a local development IdP
 */
public record OidcSettings(
    String issuer,
    String audience,
    Set<String> algorithms,
    Set<String> mfaAmr,
    Set<String> mfaAcr,
    Duration maxAuthAge,
    Duration clockSkew,
    boolean development) {

  public static final Set<String> SUPPORTED_ALGORITHMS =
      Set.of("RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA");
  public static final Duration MAX_AUTH_AGE = Duration.ofHours(1);
  public static final Duration MAX_SKEW = Duration.ofMinutes(2);

  public OidcSettings {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(audience, "audience");
    algorithms = Set.copyOf(algorithms);
    mfaAmr = Set.copyOf(mfaAmr);
    mfaAcr = Set.copyOf(mfaAcr);
    Objects.requireNonNull(maxAuthAge, "maxAuthAge");
    Objects.requireNonNull(clockSkew, "clockSkew");
    if (issuer.isBlank() || audience.isBlank()) {
      throw new IllegalArgumentException("FG-CFG-HUMAN-IDP: issuer and audience are required");
    }
    if (algorithms.isEmpty() || !SUPPORTED_ALGORITHMS.containsAll(algorithms)) {
      throw new IllegalArgumentException(
          "FG-CFG-HUMAN-IDP: algorithms must be asymmetric JWS algorithms from "
              + List.copyOf(SUPPORTED_ALGORITHMS));
    }
    if (mfaAmr.isEmpty() && mfaAcr.isEmpty()) {
      throw new IllegalArgumentException(
          "FG-CFG-HUMAN-MFA: name the IdP's documented MFA amr or acr values");
    }
    if (maxAuthAge.isNegative() || maxAuthAge.isZero() || maxAuthAge.compareTo(MAX_AUTH_AGE) > 0) {
      throw new IllegalArgumentException(
          "FG-CFG-HUMAN-FRESHNESS: max auth age must be positive and at most " + MAX_AUTH_AGE);
    }
    if (clockSkew.isNegative() || clockSkew.compareTo(MAX_SKEW) > 0) {
      throw new IllegalArgumentException("FG-CFG-HUMAN-IDP: clock skew at most " + MAX_SKEW);
    }
    URI uri = URI.create(issuer);
    boolean https = "https".equals(uri.getScheme());
    boolean loopbackHttp =
        "http".equals(uri.getScheme())
            && ("127.0.0.1".equals(uri.getHost()) || "localhost".equals(uri.getHost()));
    if (!https && !(development && loopbackHttp)) {
      throw new IllegalArgumentException(
          "FG-CFG-HUMAN-IDP-TLS: the issuer must be https (plain http only for a loopback"
              + " development IdP)");
    }
  }
}
