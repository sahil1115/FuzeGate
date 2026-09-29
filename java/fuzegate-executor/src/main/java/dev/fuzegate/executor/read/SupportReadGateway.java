package dev.fuzegate.executor.read;

import dev.fuzegate.adapters.support.SupportReadAdapter;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.read.SupportReadEnvelope;
import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.executor.credential.Credentials;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

/**
 * The executor's read path: who may call it (broker service tokens only) and the one adapter it
 * drives, over the constrained transport to the one approved support-system destination. Absent
 * configuration disables it; it never falls back to accepting unauthenticated calls.
 */
public final class SupportReadGateway {

  /** Registered id of the support system destination. */
  static final DestinationId SUPPORT_DESTINATION = new DestinationId("dest-support-desk");

  /** Wiring of an enabled read path. */
  record Enabled(TokenVerifier verifier, ReplayGuard replayGuard, SupportReadAdapter adapter) {}

  private final Optional<Enabled> enabled;
  private final Function<SupportReadEnvelope, SupportReadAdapter.ReferenceIssuer> issuers;

  private SupportReadGateway(
      Optional<Enabled> enabled,
      Function<SupportReadEnvelope, SupportReadAdapter.ReferenceIssuer> issuers) {
    this.enabled = enabled;
    this.issuers = issuers;
  }

  /**
   * The typed-reference issuer for one read (Phase 12): handles recorded in the executor's
   * database, bound to the read's tenant, run and task. Without a database a read that asks for a
   * reference fails closed.
   */
  SupportReadAdapter.ReferenceIssuer issuer(SupportReadEnvelope read) {
    return issuers.apply(read);
  }

  static SupportReadGateway from(
      ExecutorReadProperties properties,
      DeploymentEnvironment environment,
      CredentialProvider credentials) {
    return from(
        properties, environment, credentials, read -> SupportReadAdapter.ReferenceIssuer.NONE);
  }

  static SupportReadGateway from(
      ExecutorReadProperties properties,
      DeploymentEnvironment environment,
      CredentialProvider credentials,
      Function<SupportReadEnvelope, SupportReadAdapter.ReferenceIssuer> issuers) {
    if (properties.noneSet()) {
      return new SupportReadGateway(Optional.empty(), issuers);
    }
    if (!properties.allSet()) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-READ: fuzegate.executor service-issuer, service-trust-root-file,"
              + " provider-base-url and provider-credential-file must be set together");
    }
    TokenVerifier verifier =
        new TokenVerifier(
            TokenProfile.executorService(properties.serviceIssuer()),
            TrustRoot.load(Path.of(properties.serviceTrustRootFile())),
            ServiceTokens.CLAIMS);
    ApprovedDestination destination = destination(properties, environment);
    SupportReadAdapter adapter =
        new SupportReadAdapter(
            new ConstrainedTransport(
                destination, Credentials.forTransport(credentials, SUPPORT_DESTINATION)));
    return new SupportReadGateway(
        Optional.of(
            new Enabled(
                verifier, new ReplayGuard(10_000, TokenProfile.DEFAULT_CLOCK_SKEW), adapter)),
        issuers);
  }

  /**
   * The approved provider destination (ADR-0010). Plain http is refused outside DEV/CI even for a
   * registered private service.
   */
  static ApprovedDestination destination(
      ExecutorReadProperties properties, DeploymentEnvironment environment) {
    List<Cidr> ranges;
    List<X509Certificate> anchors;
    ApprovedDestination destination;
    try {
      ranges = properties.providerPrivateRanges().stream().map(Cidr::parse).toList();
      anchors =
          properties.providerTrustAnchorsFile() == null
              ? List.of()
              : ApprovedDestination.loadTrustAnchors(
                  Path.of(properties.providerTrustAnchorsFile()));
      destination =
          ApprovedDestination.fromBaseUrl(
              SUPPORT_DESTINATION, properties.providerBaseUrl(), ranges, anchors);
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-TRANSPORT: invalid provider destination: " + e.getMessage(), e);
    } catch (IOException e) {
      throw new UncheckedIOException(
          "FG-CFG-EXECUTOR-TRANSPORT: provider trust anchors could not be read", e);
    }
    if ("http".equals(destination.scheme()) && !environment.allowsDevelopmentOnlyFeatures()) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-TRANSPORT: plain http to the provider is allowed only in DEV/CI");
    }
    return destination;
  }

  Optional<Enabled> enabled() {
    return enabled;
  }
}
