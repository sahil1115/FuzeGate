package dev.fuzegate.broker.identity;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Broker identity and read-path configuration ({@code fuzegate.broker.*}). All values are set
 * together or not at all: with none, every agent API request is refused (fail closed) and the
 * WORKLOAD_IDENTITY dependency reports UNAVAILABLE; with some but not all, startup fails.
 *
 * @param workloadIssuer exact issuer of workload tokens
 * @param workloadTrustRootFile pinned JWK Set file with the workload issuer's public keys
 * @param serviceIssuer issuer name of the broker's own service identity
 * @param serviceSigningKeyFile the broker's private service signing key (its own identity, not a
 *     downstream credential)
 * @param executorBaseUrl executor base address
 */
@ConfigurationProperties("fuzegate.broker")
public record BrokerIdentityProperties(
    String workloadIssuer,
    String workloadTrustRootFile,
    String serviceIssuer,
    String serviceSigningKeyFile,
    String executorBaseUrl) {

  public boolean noneSet() {
    return workloadIssuer == null
        && workloadTrustRootFile == null
        && serviceIssuer == null
        && serviceSigningKeyFile == null
        && executorBaseUrl == null;
  }

  public boolean allSet() {
    return workloadIssuer != null
        && workloadTrustRootFile != null
        && serviceIssuer != null
        && serviceSigningKeyFile != null
        && executorBaseUrl != null;
  }
}
