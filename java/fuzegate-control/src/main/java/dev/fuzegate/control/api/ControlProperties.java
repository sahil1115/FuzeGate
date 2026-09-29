package dev.fuzegate.control.api;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Control-plane configuration ({@code fuzegate.control.*}). The human identity provider, the grant
 * signing key and the review delay are set together or not at all: with none, every control API
 * request is refused (fail closed); with some, startup fails. The workflow issuer and trust root
 * are an optional pair.
 *
 * @param humanIssuer exact OIDC issuer of the selected IdP (https; H-6 names the production IdP)
 * @param humanAudience the control API's audience at that IdP
 * @param humanAlgorithms accepted JWS algorithms (default RS256, ES256)
 * @param humanMfaAmr {@code amr} values the IdP documents as MFA
 * @param humanMfaAcr {@code acr} values the IdP documents as MFA
 * @param humanMaxAuthAge longest time since {@code auth_time} (at most one hour)
 * @param humanDevelopmentIdp whether the IdP is a local development IdP (DEV/CI only)
 * @param grantSigningKeyFile the control service's Ed25519 grant signing key
 * @param grantTtl grant lifetime (at most one hour; default five minutes)
 * @param approvalTtl how long a request stays pending (default fifteen minutes)
 * @param approvalRatePerMinute new requests per initiating principal per minute (default 10)
 * @param approvalMaxPending pending requests per tenant (default 200)
 * @param expansionDelay review delay before an approved task expansion may be published
 * @param workflowIssuer issuer of trusted-workflow tokens (optional)
 * @param workflowTrustRootFile pinned JWK Set of the workflow issuer (optional, with the issuer)
 * @param brokerServiceIssuer issuer of the broker's service tokens (optional; Phase 10: the broker
 *     opens approval requests through the internal route)
 * @param brokerServiceTrustRootFile pinned JWK Set of the broker service issuer (with the issuer)
 */
@ConfigurationProperties("fuzegate.control")
public record ControlProperties(
    String humanIssuer,
    String humanAudience,
    List<String> humanAlgorithms,
    List<String> humanMfaAmr,
    List<String> humanMfaAcr,
    Duration humanMaxAuthAge,
    Boolean humanDevelopmentIdp,
    String grantSigningKeyFile,
    Duration grantTtl,
    Duration approvalTtl,
    Integer approvalRatePerMinute,
    Integer approvalMaxPending,
    Duration expansionDelay,
    String workflowIssuer,
    String workflowTrustRootFile,
    String brokerServiceIssuer,
    String brokerServiceTrustRootFile) {

  /** Minimum expansion review delay outside DEV/CI. */
  public static final Duration MIN_PRODUCTION_DELAY = Duration.ofMinutes(15);

  public boolean noneSet() {
    return humanIssuer == null
        && humanAudience == null
        && humanMaxAuthAge == null
        && grantSigningKeyFile == null
        && expansionDelay == null;
  }

  public boolean allSet() {
    return humanIssuer != null
        && humanAudience != null
        && humanMaxAuthAge != null
        && grantSigningKeyFile != null
        && expansionDelay != null;
  }
}
