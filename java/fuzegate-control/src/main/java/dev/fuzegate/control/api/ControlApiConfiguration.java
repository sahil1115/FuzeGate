package dev.fuzegate.control.api;

import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.GrantIssuer;
import dev.fuzegate.control.human.OidcSettings;
import dev.fuzegate.control.human.OidcVerifier;
import dev.fuzegate.control.store.TokenConsumption;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.TaskAdministration;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.identity.WorkflowTokens;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import dev.fuzegate.platform.config.FuzegateProperties;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the control API and fails startup on partial or unsafe configuration (ADR-0012): a
 * development IdP or plain-http issuer outside DEV/CI, an IdP profile without MFA claims or
 * freshness, a grant lifetime above one hour, or a short expansion review delay outside DEV/CI.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ControlProperties.class)
class ControlApiConfiguration {

  private static final Logger LOG = LoggerFactory.getLogger(ControlApiConfiguration.class);

  /** Consumption records deleted per purge run, at most (D-G3-01). */
  static final int TOKEN_PURGE_BATCH = 1_000;

  @Bean
  Clock controlClock() {
    return Clock.systemUTC();
  }

  @Bean
  ControlApi controlApi(
      ControlProperties properties,
      FuzegateProperties platform,
      DataSource dataSource,
      Clock clock) {
    if (properties.noneSet()) {
      return new ControlApi(Optional.empty());
    }
    if (!properties.allSet()) {
      throw new IllegalStateException(
          "FG-CFG-CONTROL: fuzegate.control human-issuer, human-audience, human-max-auth-age,"
              + " grant-signing-key-file and expansion-delay must be set together");
    }
    OidcSettings oidc = oidcSettings(properties, platform.environment());
    Duration delay = properties.expansionDelay();
    if (!platform.environment().allowsDevelopmentOnlyFeatures()
        && delay.compareTo(ControlProperties.MIN_PRODUCTION_DELAY) < 0) {
      throw new IllegalStateException(
          "FG-CFG-CONTROL-DELAY: outside DEV/CI the expansion delay must be at least "
              + ControlProperties.MIN_PRODUCTION_DELAY);
    }
    Transactions tx = new Transactions(dataSource);
    GrantIssuer grants =
        new GrantIssuer(
            GrantKeys.loadSigner(Path.of(properties.grantSigningKeyFile())),
            Optional.ofNullable(properties.grantTtl()).orElse(Duration.ofMinutes(5)));
    ApprovalService approvals =
        new ApprovalService(
            tx,
            grants,
            new ApprovalService.Settings(
                Optional.ofNullable(properties.approvalTtl()).orElse(Duration.ofMinutes(15)),
                Optional.ofNullable(properties.approvalRatePerMinute()).orElse(10),
                Optional.ofNullable(properties.approvalMaxPending()).orElse(200)));
    TaskAdministration tasks = new TaskAdministration(tx, new TaskAdministration.Settings(delay));
    return new ControlApi(
        Optional.of(
            new ControlApi.Enabled(
                new OidcVerifier(oidc, clock),
                tx,
                approvals,
                tasks,
                new TokenConsumption(dataSource),
                workflows(properties),
                brokers(properties))));
  }

  static OidcSettings oidcSettings(ControlProperties p, DeploymentEnvironment environment) {
    boolean development = Boolean.TRUE.equals(p.humanDevelopmentIdp());
    if (development && !environment.allowsDevelopmentOnlyFeatures()) {
      throw new IllegalStateException(
          "FG-CFG-HUMAN-IDP-DEV: a development IdP (simulated MFA) is refused outside DEV/CI");
    }
    try {
      return new OidcSettings(
          p.humanIssuer(),
          p.humanAudience(),
          Set.copyOf(Optional.ofNullable(p.humanAlgorithms()).orElse(List.of("RS256", "ES256"))),
          Set.copyOf(Optional.ofNullable(p.humanMfaAmr()).orElse(List.of())),
          Set.copyOf(Optional.ofNullable(p.humanMfaAcr()).orElse(List.of())),
          p.humanMaxAuthAge(),
          Duration.ofSeconds(30),
          development);
    } catch (IllegalArgumentException e) {
      throw new IllegalStateException(e.getMessage(), e);
    }
  }

  private static Optional<ControlApi.Workflows> workflows(ControlProperties p) {
    if ((p.workflowIssuer() == null) != (p.workflowTrustRootFile() == null)) {
      throw new IllegalStateException(
          "FG-CFG-CONTROL-WORKFLOW: workflow-issuer and workflow-trust-root-file go together");
    }
    if (p.workflowIssuer() == null) {
      return Optional.empty();
    }
    return Optional.of(
        new ControlApi.Workflows(
            new TokenVerifier(
                TokenProfile.controlWorkflow(p.workflowIssuer()),
                TrustRoot.load(Path.of(p.workflowTrustRootFile())),
                WorkflowTokens.CLAIMS)));
  }

  private static Optional<ControlApi.Brokers> brokers(ControlProperties p) {
    if ((p.brokerServiceIssuer() == null) != (p.brokerServiceTrustRootFile() == null)) {
      throw new IllegalStateException(
          "FG-CFG-CONTROL-BROKER: broker-service-issuer and broker-service-trust-root-file go"
              + " together");
    }
    if (p.brokerServiceIssuer() == null) {
      return Optional.empty();
    }
    return Optional.of(
        new ControlApi.Brokers(
            new TokenVerifier(
                TokenProfile.controlService(p.brokerServiceIssuer()),
                TrustRoot.load(Path.of(p.brokerServiceTrustRootFile())),
                ServiceTokens.CLAIMS)));
  }

  /**
   * Expires pending approvals into denials, and tasks past their validity window, on a fixed
   * schedule. Time never approves anything: an expired request denies its action, and an expired
   * task permits no new effect.
   */
  @Bean(destroyMethod = "shutdownNow")
  ScheduledExecutorService approvalExpiry(ControlApi api) {
    ScheduledExecutorService executor =
        Executors.newSingleThreadScheduledExecutor(
            r -> {
              Thread thread = new Thread(r, "approval-expiry");
              thread.setDaemon(true);
              return thread;
            });
    api.enabled()
        .ifPresent(
            enabled -> {
              // The sweep catches everything itself, so the future never holds a failure.
              ScheduledFuture<?> _ =
                  executor.scheduleWithFixedDelay(
                      () -> {
                        try {
                          enabled.approvals().expireDue(100);
                        } catch (RuntimeException e) {
                          LOG.warn(
                              "approval expiry sweep failed: {}", e.getClass().getSimpleName());
                        }
                        try {
                          // The trusted clock expires tasks past their validity (Phase 10).
                          enabled.tasks().expireDue(100);
                        } catch (RuntimeException e) {
                          LOG.warn("task expiry sweep failed: {}", e.getClass().getSimpleName());
                        }
                      },
                      30,
                      30,
                      TimeUnit.SECONDS);
              // D-G3-01: bounded purge of safely expired token-consumption records only.
              ScheduledFuture<?> _ =
                  executor.scheduleWithFixedDelay(
                      () -> {
                        try {
                          enabled.tokens().purge(TOKEN_PURGE_BATCH);
                        } catch (RuntimeException e) {
                          LOG.warn(
                              "token consumption purge failed: {}", e.getClass().getSimpleName());
                        }
                      },
                      60,
                      60,
                      TimeUnit.SECONDS);
            });
    return executor;
  }
}
