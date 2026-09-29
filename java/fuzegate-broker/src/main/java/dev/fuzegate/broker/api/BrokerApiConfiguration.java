package dev.fuzegate.broker.api;

import dev.fuzegate.broker.action.ActionStatuses;
import dev.fuzegate.broker.action.ActionStore;
import dev.fuzegate.broker.action.ApprovalPort;
import dev.fuzegate.broker.action.BrokerActionProperties;
import dev.fuzegate.broker.action.BrokerWorkers;
import dev.fuzegate.broker.action.ExecutorPort;
import dev.fuzegate.broker.action.GuardedExecutorPort;
import dev.fuzegate.broker.action.HttpExecutorPort;
import dev.fuzegate.broker.action.Reconciler;
import dev.fuzegate.broker.action.RecoveryHoldReconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.action.ReplyTransaction;
import dev.fuzegate.broker.action.Settlement;
import dev.fuzegate.broker.action.StaleAuthoritySweeper;
import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.broker.idempotency.JdbcIdempotencyStore;
import dev.fuzegate.broker.identity.BrokerIdentityProperties;
import dev.fuzegate.broker.identity.WorkloadAuthenticator;
import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.broker.policy.AdmissionLimiter;
import dev.fuzegate.broker.policy.Authorities;
import dev.fuzegate.broker.policy.BrokerPolicyProperties;
import dev.fuzegate.broker.policy.JdbcActivationLedger;
import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.broker.read.AccessRecords;
import dev.fuzegate.broker.read.ExecutorClient;
import dev.fuzegate.broker.read.SupportReadService;
import dev.fuzegate.broker.release.AgentReleaseChecks;
import dev.fuzegate.broker.release.ReleaseRecords;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.broker.task.TaskStatuses;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.domain.release.Detectors;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.identity.WorkloadIdentity;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.platform.capacity.Bulkhead;
import dev.fuzegate.platform.capacity.CircuitBreaker;
import dev.fuzegate.platform.capacity.SafeRetry;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import dev.fuzegate.platform.config.FuzegateProperties;
import dev.fuzegate.platform.dispatch.DependencyState;
import dev.fuzegate.platform.dispatch.SecurityDependency;
import dev.fuzegate.platform.dispatch.SecurityDependencyProbe;
import dev.fuzegate.platform.dispatch.SensitiveDispatchGuard;
import dev.fuzegate.platform.metrics.SafeMetrics;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import javax.sql.DataSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Wires workload identity, the policy runtime and the support.read path; fails startup on partial
 * or unsafe configuration. With identity configured, policy configuration is mandatory: there is no
 * default policy and no permissive fallback.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties({
  BrokerIdentityProperties.class,
  BrokerPolicyProperties.class,
  BrokerActionProperties.class
})
class BrokerApiConfiguration {

  @Bean
  Clock brokerClock() {
    return Clock.systemUTC();
  }

  @Bean
  BrokerApi brokerApi(
      BrokerIdentityProperties properties,
      BrokerPolicyProperties policy,
      BrokerActionProperties actions,
      FuzegateProperties platform,
      DataSource dataSource,
      ObjectProvider<SensitiveDispatchGuard> guard,
      SafeMetrics metrics,
      Clock clock) {
    if (properties.noneSet()) {
      if (!actions.noneSet()) {
        throw new IllegalStateException(
            "FG-CFG-BROKER-ACTIONS: fuzegate.broker.actions requires the broker identity"
                + " configuration");
      }
      return new BrokerApi(Optional.empty());
    }
    if (!properties.allSet()) {
      throw new IllegalStateException(
          "FG-CFG-BROKER-IDENTITY: fuzegate.broker workload-issuer, workload-trust-root-file,"
              + " service-issuer, service-signing-key-file and executor-base-url must be set"
              + " together");
    }
    checkPolicy(policy, platform.environment());
    TokenVerifier verifier =
        new TokenVerifier(
            TokenProfile.workload(properties.workloadIssuer()),
            TrustRoot.load(Path.of(properties.workloadTrustRootFile())),
            WorkloadIdentity.CLAIMS);
    TokenIssuer serviceIssuer =
        TokenIssuer.load(Path.of(properties.serviceSigningKeyFile()), properties.serviceIssuer());
    JdbcTemplate jdbc = new JdbcTemplate(dataSource);
    AccessRecords records = new AccessRecords(jdbc);
    PolicyRuntime runtime = new PolicyRuntime(policy, new JdbcActivationLedger(jdbc), clock);
    SupportReadService reads =
        new SupportReadService(
            new TaskAssignments(jdbc),
            new Authorities(jdbc),
            runtime.decisions(),
            new ExecutorClient(properties.executorBaseUrl(), serviceIssuer, clock),
            records,
            new ReleaseRecords(dataSource),
            new AgentReleaseChecks(dataSource, runtime.decisions(), clock),
            clock);
    Optional<BrokerApi.Actions> transaction =
        actions(
            actions,
            properties,
            serviceIssuer,
            runtime,
            dataSource,
            // Resolved per call: the guard depends on this API's own dependency probes.
            () -> guard.getObject().sensitiveDispatchPermitted(),
            metrics,
            clock);
    return new BrokerApi(
        Optional.of(
            new BrokerApi.Enabled(
                new WorkloadAuthenticator(verifier, jdbc),
                reads,
                records,
                new AdmissionLimiter(policy.admissionPerSecond(), policy.admissionBurst(), clock),
                runtime,
                new ActionStatuses(
                    dataSource, new AgentReleaseChecks(dataSource, runtime.decisions(), clock)),
                new TaskStatuses(new TaskAssignments(jdbc), clock),
                transaction,
                new Bulkhead(
                    "agent",
                    policy.agentMaxConcurrent(),
                    policy.agentMaxWaiting(),
                    policy.agentMaxWait()),
                metrics)));
  }

  /** As below, with fresh metrics (callers without a metrics registry). */
  BrokerApi brokerApi(
      BrokerIdentityProperties properties,
      BrokerPolicyProperties policy,
      BrokerActionProperties actions,
      FuzegateProperties platform,
      DataSource dataSource,
      ObjectProvider<SensitiveDispatchGuard> guard,
      Clock clock) {
    return brokerApi(
        properties, policy, actions, platform, dataSource, guard, new SafeMetrics(), clock);
  }

  /** As below, with fresh metrics. */
  static Optional<BrokerApi.Actions> actions(
      BrokerActionProperties actions,
      BrokerIdentityProperties properties,
      TokenIssuer serviceIssuer,
      PolicyRuntime runtime,
      DataSource dataSource,
      BooleanSupplier permit,
      Clock clock) {
    return actions(
        actions, properties, serviceIssuer, runtime, dataSource, permit, new SafeMetrics(), clock);
  }

  /**
   * The refund transaction (Phase 10), when configured. It is refused, and its workers do nothing,
   * while the platform's sensitive dispatch guard is closed.
   */
  static Optional<BrokerApi.Actions> actions(
      BrokerActionProperties actions,
      BrokerIdentityProperties properties,
      TokenIssuer serviceIssuer,
      PolicyRuntime runtime,
      DataSource dataSource,
      BooleanSupplier permit,
      SafeMetrics metrics,
      Clock clock) {
    if (actions.noneSet()) {
      return Optional.empty();
    }
    if (!actions.allSet()) {
      throw new IllegalStateException(
          "FG-CFG-BROKER-ACTIONS: fuzegate.broker.actions executor-id, grant-trust-file and"
              + " control-base-url must be set together");
    }
    ExecutorId executorId;
    GrantKeys.Trust trust;
    try {
      executorId = new ExecutorId(actions.executorId());
      trust = GrantKeys.loadTrust(Path.of(actions.grantTrustFile()));
    } catch (RuntimeException e) {
      throw new IllegalStateException(
          "FG-CFG-BROKER-ACTIONS: invalid executor id or grant trust file", e);
    }
    JdbcTemplate jdbc = new JdbcTemplate(dataSource);
    TaskAssignments tasks = new TaskAssignments(jdbc);
    JdbcBudgetLedger ledger = new JdbcBudgetLedger(dataSource);
    ActionStore store = new ActionStore(dataSource);
    // Phase 17: a circuit breaker and bounded retries of reads only; a dispatch is asked once.
    ExecutorPort executor =
        new GuardedExecutorPort(
            new HttpExecutorPort(properties.executorBaseUrl(), serviceIssuer, clock),
            new CircuitBreaker("executor", 5, Duration.ofSeconds(10), clock),
            SafeRetry.standard(),
            metrics);
    RefundTransaction transaction =
        new RefundTransaction(
            tasks,
            new Authorities(jdbc),
            runtime.decisions(),
            new JdbcIdempotencyStore(dataSource, new SecureRandom()),
            ledger,
            new IntentCommitter(dataSource),
            store,
            executor,
            new ApprovalPort.Http(actions.controlBaseUrl(), serviceIssuer, clock),
            new GrantVerifier(trust, Duration.ofSeconds(5)),
            executorId,
            permit,
            clock);
    Optional<ReplyTransaction> replies = Optional.empty();
    if (actions.replyExecutorId() != null) {
      ExecutorId replyExecutor;
      try {
        replyExecutor = new ExecutorId(actions.replyExecutorId());
      } catch (RuntimeException e) {
        throw new IllegalStateException("FG-CFG-BROKER-ACTIONS: invalid reply executor id", e);
      }
      // No detector is selected in the pilot (policy NONE, no trusted signal key): the
      // deterministic release checks decide alone.
      replies =
          Optional.of(
              new ReplyTransaction(
                  tasks,
                  new Authorities(jdbc),
                  runtime.decisions(),
                  new JdbcIdempotencyStore(dataSource, new SecureRandom()),
                  ledger,
                  new IntentCommitter(dataSource),
                  store,
                  executor,
                  new ApprovalPort.Http(actions.controlBaseUrl(), serviceIssuer, clock),
                  new GrantVerifier(trust, Duration.ofSeconds(5)),
                  new ReleaseRecords(dataSource),
                  Detectors.Policy.NONE,
                  Optional.empty(),
                  (token, now) -> {
                    throw new IllegalStateException("no detector signal key is trusted");
                  },
                  replyExecutor,
                  permit,
                  clock));
    }
    BrokerWorkers workers =
        new BrokerWorkers(
            transaction,
            replies,
            new StaleAuthoritySweeper(dataSource, store, tasks, ledger, clock),
            new Reconciler(dataSource, new DispatchRecovery(dataSource), executor, store, clock),
            new Settlement(
                dataSource,
                ledger,
                store,
                new AgentReleaseChecks(dataSource, runtime.decisions(), clock)),
            store,
            permit);
    return Optional.of(
        new BrokerApi.Actions(
            transaction,
            replies,
            workers,
            Optional.of(new RecoveryHoldReconciler(dataSource, executor, store, metrics))));
  }

  /**
   * Runs the broker's background steps every two seconds on one daemon thread. Each tick returns at
   * once while the sensitive dispatch guard is closed (every running service in Phase 10).
   */
  @Bean(destroyMethod = "shutdownNow")
  ScheduledExecutorService brokerWorkerScheduler(BrokerApi api) {
    ScheduledExecutorService scheduler =
        Executors.newSingleThreadScheduledExecutor(
            r -> {
              Thread t = new Thread(r, "fuzegate-broker-workers");
              t.setDaemon(true);
              return t;
            });
    if (api.workers().isPresent()) {
      BrokerWorkers workers = api.workers().get();
      // The tick catches its own failures, so the periodic task never ends by exception.
      var _ = scheduler.scheduleWithFixedDelay(() -> workers.tick(50), 2, 2, TimeUnit.SECONDS);
    }
    if (api.recovery().isPresent()) {
      RecoveryHoldReconciler recovery = api.recovery().get();
      // Phase 17: restore recovery holds are looked up whether or not dispatch is permitted (it is
      // not while a recovery fence is up). A lookup sends nothing; failures leave holds open.
      var _ =
          scheduler.scheduleWithFixedDelay(
              () -> {
                try {
                  recovery.sweep(50);
                } catch (java.sql.SQLException | RuntimeException e) {
                  org.slf4j.LoggerFactory.getLogger(BrokerApiConfiguration.class)
                      .warn("recovery hold sweep failed: {}", e.getClass().getSimpleName());
                }
              },
              5,
              5,
              TimeUnit.SECONDS);
    }
    return scheduler;
  }

  /** Startup rules for policy configuration (fail closed before any request is accepted). */
  static void checkPolicy(BrokerPolicyProperties policy, DeploymentEnvironment environment) {
    if (policy.trustFile() == null
        || policy.bundleDirectory() == null
        || policy.expansionDelay() == null) {
      throw new IllegalStateException(
          "FG-CFG-POLICY: fuzegate.policy trust-file, bundle-directory and expansion-delay are"
              + " required when the agent API is enabled");
    }
    if (policy.expansionDelay().isNegative()) {
      throw new IllegalStateException("FG-CFG-POLICY-DELAY: expansion-delay must not be negative");
    }
    boolean nativeSet = policy.nativeLibrary() != null;
    boolean digestValid =
        policy.nativeLibrarySha256() != null
            && policy.nativeLibrarySha256().matches("[0-9a-f]{64}");
    if (nativeSet != (policy.nativeLibrarySha256() != null) || (nativeSet && !digestValid)) {
      throw new IllegalStateException(
          "FG-CFG-POLICY-NATIVE: native-library and a lowercase hex native-library-sha256 must be"
              + " set together");
    }
    if (!environment.allowsDevelopmentOnlyFeatures()) {
      if (!nativeSet) {
        throw new IllegalStateException(
            "FG-CFG-POLICY-NATIVE: outside DEV/CI the Cedar native library must be a pinned,"
                + " digest-checked file; runtime extraction is refused");
      }
      if (policy.expansionDelay().compareTo(BrokerPolicyProperties.MIN_PRODUCTION_DELAY) < 0) {
        throw new IllegalStateException(
            "FG-CFG-POLICY-DELAY: outside DEV/CI the expansion delay must be at least "
                + BrokerPolicyProperties.MIN_PRODUCTION_DELAY);
      }
    }
  }

  /** DATA_RELEASE is READY while the release state can be read (Phase 12). */
  @Bean
  SecurityDependencyProbe dataReleaseProbe(DataSource dataSource) {
    return new dev.fuzegate.platform.dispatch.DataReleaseProbe(dataSource);
  }

  /** KILL_STATE is READY while the kill switches and leases can be read (Phase 11). */
  @Bean
  SecurityDependencyProbe killStateProbe(DataSource dataSource) {
    return new dev.fuzegate.platform.dispatch.KillStateProbe(dataSource);
  }

  /** WORKLOAD_IDENTITY is READY only when a pinned workload trust root is configured. */
  @Bean
  SecurityDependencyProbe workloadIdentityProbe(BrokerApi api) {
    return new SecurityDependencyProbe() {
      @Override
      public SecurityDependency dependency() {
        return SecurityDependency.WORKLOAD_IDENTITY;
      }

      @Override
      public DependencyState currentState() {
        return api.isEnabled() ? DependencyState.READY : DependencyState.UNAVAILABLE;
      }
    };
  }

  /** POLICY_EVALUATOR is READY only while a verified bundle is active. */
  @Bean
  SecurityDependencyProbe policyEvaluatorProbe(BrokerApi api) {
    return new SecurityDependencyProbe() {
      @Override
      public SecurityDependency dependency() {
        return SecurityDependency.POLICY_EVALUATOR;
      }

      @Override
      public DependencyState currentState() {
        return api.policyReady() ? DependencyState.READY : DependencyState.UNAVAILABLE;
      }
    };
  }
}
