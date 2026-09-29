package dev.fuzegate.executor.read;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Executor read-path configuration ({@code fuzegate.executor.*}). Either the four required values
 * are set, or none: with none, the support.read endpoint refuses every request (fail closed); with
 * some but not all, startup fails.
 *
 * @param serviceIssuer expected issuer of broker service tokens
 * @param serviceTrustRootFile pinned JWK Set file with the broker service issuer's public keys
 * @param providerBaseUrl protected-system base address (trusted configuration, never from agents)
 * @param providerCredentialFile file holding the provider API key; only the executor mounts it
 * @param providerPrivateRanges private address ranges registered for the provider (ADR-0010); the
 *     provider may resolve only into these. Empty means a public destination (public addresses
 *     only). Required for plain http.
 * @param providerTrustAnchorsFile optional PEM file of pinned TLS trust anchors for an https
 *     provider; without it the JDK trust store is used
 */
@ConfigurationProperties("fuzegate.executor")
public record ExecutorReadProperties(
    String serviceIssuer,
    String serviceTrustRootFile,
    String providerBaseUrl,
    String providerCredentialFile,
    List<String> providerPrivateRanges,
    String providerTrustAnchorsFile) {

  public ExecutorReadProperties {
    providerPrivateRanges = providerPrivateRanges == null ? List.of() : providerPrivateRanges;
  }

  boolean noneSet() {
    return serviceIssuer == null
        && serviceTrustRootFile == null
        && providerBaseUrl == null
        && providerCredentialFile == null
        && providerPrivateRanges.isEmpty()
        && providerTrustAnchorsFile == null;
  }

  boolean allSet() {
    return serviceIssuer != null
        && serviceTrustRootFile != null
        && providerBaseUrl != null
        && providerCredentialFile != null;
  }
}
