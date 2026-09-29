package dev.fuzegate.supervisor;

import dev.fuzegate.identity.OperatorTokens;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.supervisor.actuator.KubernetesActuator;
import dev.fuzegate.supervisor.actuator.WorkloadActuator;
import dev.fuzegate.supervisor.api.SupervisorApi;
import dev.fuzegate.supervisor.kill.ExecutorContainment;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.supervisor.kill.KillLatch;
import dev.fuzegate.supervisor.kill.KillStore;
import dev.fuzegate.supervisor.kill.LeaseKeeper;
import dev.fuzegate.supervisor.kill.Operators;
import dev.fuzegate.supervisor.kill.TaskStopMonitor;
import dev.fuzegate.supervisor.kill.TripwireMonitor;
import java.net.URI;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the independent kill path (Phase 11, ADR-0016). Its compute is its own: the admin listener
 * is this process's (only the operator network reaches it), containment runs on this process's own
 * worker threads, and leases are renewed on their own scheduler thread, never in a broker pool. Its
 * database pool is its own role's, which may use the connection slots PostgreSQL reserves for it.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(SupervisorProperties.class)
class SupervisorConfiguration {

  @Bean
  Clock supervisorClock() {
    return Clock.systemUTC();
  }

  @Bean
  KillStore killStore(DataSource dataSource) {
    return new KillStore(dataSource);
  }

  @Bean
  KillLatch killLatch(SupervisorProperties properties) {
    return new KillLatch(Optional.ofNullable(properties.latchDirectory()).map(Path::of));
  }

  @Bean
  WorkloadActuator workloadActuator(SupervisorProperties properties) {
    SupervisorProperties.Kubernetes k = properties.kubernetes();
    if (!k.configured()) {
      return WorkloadActuator.NONE;
    }
    if (k.apiUrl() == null
        || k.tokenFile() == null
        || k.caFile() == null
        || k.workloadNamespace() == null) {
      throw new IllegalStateException(
          "FG-CFG-SUPERVISOR: fuzegate.supervisor.kubernetes api-url, token-file, ca-file and"
              + " workload-namespace must be set together");
    }
    return KubernetesActuator.of(k.apiUrl(), k.tokenFile(), k.caFile(), k.workloadNamespace());
  }

  @Bean
  ExecutorContainment executorContainment(SupervisorProperties properties, Clock clock) {
    SupervisorProperties.Executor e = properties.executor();
    if (!e.configured()) {
      return ExecutorContainment.NONE;
    }
    if (e.baseUrl() == null || e.serviceIssuer() == null || e.signingKeyFile() == null) {
      throw new IllegalStateException(
          "FG-CFG-SUPERVISOR: fuzegate.supervisor.executor base-url, service-issuer and"
              + " signing-key-file must be set together");
    }
    return ExecutorContainment.http(
        URI.create(e.baseUrl()),
        TokenIssuer.load(Path.of(e.signingKeyFile()), e.serviceIssuer()),
        clock);
  }

  @Bean(destroyMethod = "shutdownNow")
  ExecutorService containmentWorkers(SupervisorProperties properties) {
    return Executors.newFixedThreadPool(
        Math.max(1, properties.workerThreads()), named("fg-containment"));
  }

  @Bean
  KillCoordinator killCoordinator(
      KillStore store,
      KillLatch latch,
      WorkloadActuator actuator,
      ExecutorContainment executor,
      ExecutorService containmentWorkers,
      Clock clock) {
    return new KillCoordinator(
        store, latch, actuator, executor, containmentWorkers, clock, Duration.ofSeconds(1));
  }

  @Bean
  Operators operators(KillStore store, Clock clock, SupervisorProperties properties) {
    return new Operators(store, clock, properties.operatorCacheMaxAge());
  }

  @Bean
  TaskStopMonitor taskStopMonitor(
      KillStore store, KillCoordinator coordinator, SupervisorProperties properties) {
    Set<String> containOn = new HashSet<>(properties.taskStop().containOn());
    if (!SupervisorProperties.TaskStop.STOP_STATES.containsAll(containOn)) {
      throw new IllegalStateException(
          "FG-CFG-SUPERVISOR: task-stop contain-on names only PAUSED, COMPLETED, EXPIRED or"
              + " REVOKED");
    }
    return new TaskStopMonitor(store, coordinator, containOn);
  }

  /** Release tripwires into run containment (Phase 12). */
  @Bean
  TripwireMonitor tripwireMonitor(KillStore store, KillCoordinator coordinator) {
    return new TripwireMonitor(store, coordinator);
  }

  @Bean
  LeaseKeeper leaseKeeper(
      KillStore store,
      KillLatch latch,
      KillCoordinator coordinator,
      Operators operators,
      SupervisorProperties properties,
      Clock clock) {
    SupervisorProperties.Leases leases = properties.leases();
    if (leases.renewInterval().multipliedBy(3).compareTo(leases.ttl()) > 0) {
      throw new IllegalStateException(
          "FG-CFG-SUPERVISOR: the lease renew interval must be at most a third of its ttl");
    }
    return new LeaseKeeper(
        store,
        latch,
        coordinator,
        operators,
        properties.instanceId(),
        leases.enabled(),
        leases.ttl(),
        clock);
  }

  /** The supervisor's own scheduler: the lease tick, task-stop reports and release tripwires. */
  @Bean(destroyMethod = "shutdownNow")
  ScheduledExecutorService supervisorScheduler(
      LeaseKeeper leases,
      TaskStopMonitor taskStops,
      TripwireMonitor tripwires,
      SupervisorProperties properties) {
    ScheduledExecutorService scheduler =
        Executors.newScheduledThreadPool(2, named("fg-supervisor-tick"));
    var _ =
        scheduler.scheduleWithFixedDelay(
            leases, 0, properties.leases().renewInterval().toMillis(), TimeUnit.MILLISECONDS);
    var _ =
        scheduler.scheduleWithFixedDelay(
            taskStops,
            properties.taskStop().scanInterval().toMillis(),
            properties.taskStop().scanInterval().toMillis(),
            TimeUnit.MILLISECONDS);
    // Tripwires are scanned every two seconds: the pre-send check already refuses the tripped run,
    // this contains it (revocation, egress cut, workload stop, report).
    var _ = scheduler.scheduleWithFixedDelay(tripwires, 2_000, 2_000, TimeUnit.MILLISECONDS);
    return scheduler;
  }

  @Bean
  SupervisorApi supervisorApi(
      SupervisorProperties properties,
      Operators operators,
      KillCoordinator coordinator,
      KillStore store,
      KillLatch latch,
      TaskStopMonitor taskStops,
      Clock clock) {
    boolean issuer = properties.operatorIssuer() != null;
    boolean trust = properties.operatorTrustRootFile() != null;
    if (issuer != trust) {
      throw new IllegalStateException(
          "FG-CFG-SUPERVISOR: fuzegate.supervisor operator-issuer and operator-trust-root-file"
              + " must be set together");
    }
    Optional<TokenVerifier> verifier =
        issuer
            ? Optional.of(
                new TokenVerifier(
                    TokenProfile.operator(properties.operatorIssuer()),
                    TrustRoot.load(Path.of(properties.operatorTrustRootFile())),
                    OperatorTokens.CLAIMS))
            : Optional.empty();
    return new SupervisorApi(
        verifier,
        new ReplayGuard(10_000, TokenProfile.DEFAULT_CLOCK_SKEW),
        operators,
        coordinator,
        store,
        latch,
        taskStops,
        clock);
  }

  private static ThreadFactory named(String prefix) {
    AtomicInteger n = new AtomicInteger();
    return runnable -> {
      Thread t = new Thread(runnable, prefix + "-" + n.incrementAndGet());
      t.setDaemon(true);
      return t;
    };
  }
}
