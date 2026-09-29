package dev.fuzegate.supervisor;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The supervisor's trusted configuration ({@code fuzegate.supervisor.*}, Phase 11, ADR-0016). Every
 * group is optional and off by default; a partly configured group refuses startup ({@code
 * FG-CFG-SUPERVISOR}).
 *
 * @param instanceId this supervisor's identity as a lease holder
 * @param operatorIssuer the pinned operator issuer (with {@code operatorTrustRootFile}); without
 *     both, the admin API answers 503
 * @param operatorTrustRootFile the operator issuer's public keys
 * @param operatorCacheMaxAge how long a last-known operator entry may authorize a kill (never a
 *     recovery) while the database cannot be read
 * @param leases kill-lease renewal
 * @param latchDirectory where pending kill latches are kept durably (none: memory only)
 * @param executor the executor's containment routes
 * @param kubernetes the workload runtime/network actuator
 * @param taskStop containment on task lifecycle changes
 * @param workerThreads the supervisor's own containment worker threads
 */
@ConfigurationProperties("fuzegate.supervisor")
public record SupervisorProperties(
    String instanceId,
    String operatorIssuer,
    String operatorTrustRootFile,
    Duration operatorCacheMaxAge,
    Leases leases,
    String latchDirectory,
    Executor executor,
    Kubernetes kubernetes,
    TaskStop taskStop,
    Integer workerThreads) {

  public SupervisorProperties {
    instanceId = instanceId == null ? "fuzegate-supervisor" : instanceId;
    operatorCacheMaxAge =
        operatorCacheMaxAge == null ? Duration.ofMinutes(30) : operatorCacheMaxAge;
    leases = leases == null ? new Leases(false, null, null) : leases;
    executor = executor == null ? new Executor(null, null, null) : executor;
    kubernetes = kubernetes == null ? new Kubernetes(null, null, null, null) : kubernetes;
    taskStop = taskStop == null ? new TaskStop(null, null) : taskStop;
    workerThreads = workerThreads == null ? 4 : workerThreads;
  }

  /**
   * Kill-lease renewal.
   *
   * @param enabled whether this supervisor renews leases (off: every executor denies once leases
   *     run out, which is the fail-closed default)
   * @param ttl lease lifetime (5 s to 10 min)
   * @param renewInterval renewal period, less than a third of the lifetime
   */
  public record Leases(boolean enabled, Duration ttl, Duration renewInterval) {
    public Leases {
      ttl = ttl == null ? Duration.ofSeconds(30) : ttl;
      renewInterval = renewInterval == null ? Duration.ofSeconds(5) : renewInterval;
    }
  }

  /**
   * The executor's containment routes.
   *
   * @param baseUrl the executor's base URL
   * @param serviceIssuer the supervisor's own service issuer
   * @param signingKeyFile the supervisor's service signing key (private JWK)
   */
  public record Executor(String baseUrl, String serviceIssuer, String signingKeyFile) {
    boolean configured() {
      return baseUrl != null || serviceIssuer != null || signingKeyFile != null;
    }
  }

  /**
   * The Kubernetes actuator: the supervisor's own service-account credential, restricted by RBAC to
   * labelling and deleting pods in the workload namespace.
   *
   * @param apiUrl the API server
   * @param tokenFile the service-account token
   * @param caFile the cluster CA
   * @param workloadNamespace the namespace holding agent workloads
   */
  public record Kubernetes(
      String apiUrl, String tokenFile, String caFile, String workloadNamespace) {
    boolean configured() {
      return apiUrl != null || tokenFile != null || caFile != null || workloadNamespace != null;
    }
  }

  /**
   * Task-stop containment.
   *
   * @param containOn task states whose bound runs are contained (killed, cut and stopped)
   * @param scanInterval how often task changes are reported
   */
  public record TaskStop(List<String> containOn, Duration scanInterval) {
    static final Set<String> STOP_STATES = Set.of("PAUSED", "COMPLETED", "EXPIRED", "REVOKED");

    public TaskStop {
      containOn = containOn == null ? List.of() : List.copyOf(containOn);
      scanInterval = scanInterval == null ? Duration.ofSeconds(10) : scanInterval;
    }
  }
}
