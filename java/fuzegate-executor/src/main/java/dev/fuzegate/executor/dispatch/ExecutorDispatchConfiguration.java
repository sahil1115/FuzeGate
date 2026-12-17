package dev.fuzegate.executor.dispatch;

import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.domain.adapter.ReplyDeclarations;
import dev.fuzegate.domain.release.Detectors;
import dev.fuzegate.executor.containment.ContainmentGateway;
import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.executor.credential.RotatingCredentialProvider;
import dev.fuzegate.executor.kill.JdbcKillLiveness;
import dev.fuzegate.executor.release.ReleaseGate;
import dev.fuzegate.executor.release.ReleaseStore;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import dev.fuzegate.platform.config.FuzegateProperties;
import dev.fuzegate.platform.dispatch.SensitiveDispatchGuard;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import javax.sql.DataSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Wires the executor's dispatch path (Phase 8); see {@link ExecutorDispatchProperties}. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ExecutorDispatchProperties.class)
class ExecutorDispatchConfiguration {

  /** Registered id of the synthetic payments provider destination. */
  static final DestinationId PAYMENTS_DESTINATION = new DestinationId("dest-synthetic-payments");

  /** Grant lifetime checks allow at most this much clock skew (conservatively, see verifier). */
  static final Duration GRANT_SKEW = Duration.ofSeconds(5);

  @Bean
  DispatchGateway dispatchGateway(
      ExecutorDispatchProperties properties,
      @Value("${fuzegate.executor.service-issuer:#{null}}") String serviceIssuer,
      @Value("${fuzegate.executor.service-trust-root-file:#{null}}") String serviceTrustRoot,
      FuzegateProperties platform,
      CredentialProvider credentials,
      DataSource dataSource,
      SensitiveDispatchGuard guard) {
    return from(
        properties,
        serviceIssuer,
        serviceTrustRoot,
        platform.environment(),
        credentials,
        dataSource,
        guard::sensitiveDispatchPermitted);
  }

  static DispatchGateway from(
      ExecutorDispatchProperties properties,
      String serviceIssuer,
      String serviceTrustRoot,
      DeploymentEnvironment environment,
      CredentialProvider credentials,
      DataSource dataSource,
      BooleanSupplier permit) {
    if (properties.noneSet()) {
      return DispatchGateway.disabled();
    }
    if (!properties.allSet() || serviceIssuer == null || serviceTrustRoot == null) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-DISPATCH: fuzegate.executor.dispatch executor-id, grant-trust-file"
              + " and payments-base-url must be set together, with the executor's service-issuer"
              + " and service-trust-root-file");
    }
    ExecutorId self;
    GrantKeys.Trust trust;
    try {
      self = new ExecutorId(properties.executorId());
      trust = GrantKeys.loadTrust(Path.of(properties.grantTrustFile()));
    } catch (RuntimeException e) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-DISPATCH: invalid executor id or grant trust file", e);
    }
    Clock clock = Clock.systemUTC();
    RefundDispatcher dispatcher =
        new RefundDispatcher(
            self,
            dataSource,
            new JdbcKillLiveness(dataSource),
            new GrantVerifier(trust, GRANT_SKEW),
            credentials,
            destination(properties, environment),
            Environment.SANDBOX,
            HostResolver.SYSTEM,
            permit,
            clock);
    TokenVerifier verifier =
        new TokenVerifier(
            TokenProfile.executorService(serviceIssuer),
            TrustRoot.load(Path.of(serviceTrustRoot)),
            ServiceTokens.CLAIMS);
    return DispatchGateway.of(
        verifier,
        new ReplayGuard(10_000, TokenProfile.DEFAULT_CLOCK_SKEW),
        dispatcher,
        replies(properties, environment, credentials, dataSource, trust, permit, clock),
        permit,
        clock);
  }

  /**
   * Runs the executor's outbox worker every two seconds on one daemon thread (plan PHASE 1), so a
   * committed order whose single dispatch request was lost is still dispatched. The tick does
   * nothing while the sensitive dispatch guard is closed.
   */
  @Bean(destroyMethod = "shutdownNow")
  ScheduledExecutorService dispatchOutboxScheduler(DispatchGateway gateway) {
    ScheduledExecutorService scheduler =
        Executors.newSingleThreadScheduledExecutor(
            r -> {
              Thread t = new Thread(r, "fuzegate-executor-outbox");
              t.setDaemon(true);
              return t;
            });
    // The tick catches its own failures, so the periodic task never ends by exception.
    var _ = scheduler.scheduleWithFixedDelay(() -> gateway.dispatchDue(20), 2, 2, TimeUnit.SECONDS);
    return scheduler;
  }

  /** Registered id of the synthetic customer-reply sink (Phase 12). */
  static final DestinationId REPLY_DESTINATION = ReplyDeclarations.DESTINATION;

  /**
   * The reply path (Phase 12), when {@code reply-executor-id} is set: its own executor identity,
   * the reply sink registered as its own destination on the synthetic provider, and the release
   * checks. No detector is selected in the pilot (the detector policy is NONE and no signal key is
   * trusted), so the deterministic checks decide alone.
   */
  static Optional<ReplyDispatcher> replies(
      ExecutorDispatchProperties properties,
      DeploymentEnvironment environment,
      CredentialProvider credentials,
      DataSource dataSource,
      GrantKeys.Trust trust,
      BooleanSupplier permit,
      Clock clock) {
    if (properties.replyExecutorId() == null) {
      return Optional.empty();
    }
    ExecutorId replySelf;
    try {
      replySelf = new ExecutorId(properties.replyExecutorId());
    } catch (RuntimeException e) {
      throw new IllegalStateException("FG-CFG-EXECUTOR-DISPATCH: invalid reply executor id", e);
    }
    ApprovedDestination payments = destination(properties, environment);
    ApprovedDestination sink =
        ApprovedDestination.fromBaseUrl(
            REPLY_DESTINATION,
            properties.paymentsBaseUrl(),
            properties.paymentsPrivateRanges().stream().map(Cidr::parse).toList(),
            payments.trustAnchors());
    return Optional.of(
        new ReplyDispatcher(
            replySelf,
            dataSource,
            new JdbcKillLiveness(dataSource),
            new GrantVerifier(trust, GRANT_SKEW),
            credentials,
            sink,
            Environment.SANDBOX,
            HostResolver.SYSTEM,
            new ReleaseGate(
                new ReleaseStore(dataSource, new java.security.SecureRandom()),
                Detectors.Policy.NONE,
                Optional.empty(),
                (token, now) -> {
                  throw new IllegalStateException("no detector signal key is trusted");
                },
                clock),
            permit,
            clock));
  }

  /** The executor's read-only reply services (Phase 12), with the reply path. */
  @Bean
  ReplyServicesGateway replyServicesGateway(
      ExecutorDispatchProperties properties,
      @Value("${fuzegate.executor.service-issuer:#{null}}") String serviceIssuer,
      @Value("${fuzegate.executor.service-trust-root-file:#{null}}") String serviceTrustRoot,
      FuzegateProperties platform,
      CredentialProvider credentials,
      DataSource dataSource,
      SensitiveDispatchGuard guard) {
    if (properties.noneSet() || properties.replyExecutorId() == null) {
      return ReplyServicesGateway.disabled();
    }
    if (!properties.allSet() || serviceIssuer == null || serviceTrustRoot == null) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-DISPATCH: the reply path needs the dispatch path configured");
    }
    GrantKeys.Trust trust = GrantKeys.loadTrust(Path.of(properties.grantTrustFile()));
    ReplyDispatcher dispatcher =
        replies(
                properties,
                platform.environment(),
                credentials,
                dataSource,
                trust,
                guard::sensitiveDispatchPermitted,
                Clock.systemUTC())
            .orElseThrow();
    return ReplyServicesGateway.of(
        new TokenVerifier(
            TokenProfile.executorService(serviceIssuer),
            TrustRoot.load(Path.of(serviceTrustRoot)),
            ServiceTokens.CLAIMS),
        new ReplayGuard(10_000, TokenProfile.DEFAULT_CLOCK_SKEW),
        dispatcher,
        dataSource,
        Clock.systemUTC());
  }

  /**
   * The executor's read-only refund services (Phase 10): configured with the dispatch path, but not
   * gated by the sensitive dispatch guard, since they change nothing at the provider.
   */
  @Bean
  RefundServicesGateway refundServicesGateway(
      ExecutorDispatchProperties properties,
      @Value("${fuzegate.executor.service-issuer:#{null}}") String serviceIssuer,
      @Value("${fuzegate.executor.service-trust-root-file:#{null}}") String serviceTrustRoot,
      FuzegateProperties platform,
      CredentialProvider credentials,
      DataSource dataSource) {
    if (properties.noneSet()) {
      return RefundServicesGateway.disabled();
    }
    if (!properties.allSet() || serviceIssuer == null || serviceTrustRoot == null) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-DISPATCH: fuzegate.executor.dispatch executor-id, grant-trust-file"
              + " and payments-base-url must be set together, with the executor's service-issuer"
              + " and service-trust-root-file");
    }
    return RefundServicesGateway.forDestination(
        new TokenVerifier(
            TokenProfile.executorService(serviceIssuer),
            TrustRoot.load(Path.of(serviceTrustRoot)),
            ServiceTokens.CLAIMS),
        new ReplayGuard(10_000, TokenProfile.DEFAULT_CLOCK_SKEW),
        destination(properties, platform.environment()),
        credentials,
        HostResolver.SYSTEM,
        dataSource,
        Clock.systemUTC());
  }

  /**
   * The executor's containment routes for the supervisor (Phase 11): off unless the supervisor's
   * issuer and trust root are configured, and then only with the payments destination configured.
   * Not gated by the sensitive dispatch guard.
   */
  @Bean
  ContainmentGateway containmentGateway(
      ExecutorDispatchProperties properties,
      @Value("${fuzegate.executor.supervisor-issuer:#{null}}") String supervisorIssuer,
      @Value("${fuzegate.executor.supervisor-trust-root-file:#{null}}") String supervisorTrustRoot,
      FuzegateProperties platform,
      RotatingCredentialProvider credentials,
      DataSource dataSource) {
    if (supervisorIssuer == null && supervisorTrustRoot == null) {
      return ContainmentGateway.disabled();
    }
    if (supervisorIssuer == null || supervisorTrustRoot == null || !properties.allSet()) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-CONTAINMENT: fuzegate.executor.supervisor-issuer and"
              + " supervisor-trust-root-file must be set together, with the dispatch destination");
    }
    return ContainmentGateway.forDestination(
        new TokenVerifier(
            TokenProfile.supervisorService(supervisorIssuer),
            TrustRoot.load(Path.of(supervisorTrustRoot)),
            ServiceTokens.CLAIMS),
        new ReplayGuard(1_000, TokenProfile.DEFAULT_CLOCK_SKEW),
        destination(properties, platform.environment()),
        credentials,
        HostResolver.SYSTEM,
        dataSource,
        Clock.systemUTC());
  }

  /** The approved payments destination; plain http only for a private service in DEV/CI. */
  static ApprovedDestination destination(
      ExecutorDispatchProperties properties, DeploymentEnvironment environment) {
    ApprovedDestination destination;
    try {
      List<Cidr> ranges = properties.paymentsPrivateRanges().stream().map(Cidr::parse).toList();
      List<X509Certificate> anchors =
          properties.paymentsTrustAnchorsFile() == null
              ? List.of()
              : ApprovedDestination.loadTrustAnchors(
                  Path.of(properties.paymentsTrustAnchorsFile()));
      destination =
          ApprovedDestination.fromBaseUrl(
              PAYMENTS_DESTINATION, properties.paymentsBaseUrl(), ranges, anchors);
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-TRANSPORT: invalid payments destination: " + e.getMessage(), e);
    } catch (IOException e) {
      throw new UncheckedIOException(
          "FG-CFG-EXECUTOR-TRANSPORT: payments trust anchors could not be read", e);
    }
    if ("http".equals(destination.scheme()) && !environment.allowsDevelopmentOnlyFeatures()) {
      throw new IllegalStateException(
          "FG-CFG-EXECUTOR-TRANSPORT: plain http to the payments provider is allowed only in"
              + " DEV/CI");
    }
    return destination;
  }
}
