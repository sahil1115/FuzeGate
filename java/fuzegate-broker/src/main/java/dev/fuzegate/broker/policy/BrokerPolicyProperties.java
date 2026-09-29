package dev.fuzegate.broker.policy;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Policy configuration ({@code fuzegate.policy.*}). Required whenever the agent API is enabled:
 * there is no default policy and no permissive fallback. All paths come from trusted deployment
 * configuration and are read-only mounts; none is settable from a request.
 *
 * @param trustFile pinned bundle verification keys (public keys only)
 * @param bundleDirectory directory of signed bundle files
 * @param expansionDelay how long a reviewed, possibly expanding bundle waits before activation (at
 *     least 15 minutes outside DEV/CI)
 * @param reloadInterval how often the bundle directory is re-read
 * @param evaluatorPoolSize maximum concurrent evaluator processes
 * @param evaluationTimeout hard wall-clock deadline per evaluation, including IPC
 * @param nativeLibrary pinned Cedar native library path (required outside DEV/CI)
 * @param nativeLibrarySha256 its lowercase hex SHA-256 (required with nativeLibrary)
 * @param admissionPerSecond per-workload request rate admitted before any parsing or evaluation
 * @param admissionBurst per-workload burst
 * @param agentMaxConcurrent agent requests served at once (Phase 17: the agent capacity partition;
 *     administrative, evidence and revocation work never share it)
 * @param agentMaxWaiting agent requests allowed to wait for a slot; any more are refused at once
 * @param agentMaxWait how long a waiting agent request waits before it is refused (503)
 */
@ConfigurationProperties("fuzegate.policy")
public record BrokerPolicyProperties(
    String trustFile,
    String bundleDirectory,
    Duration expansionDelay,
    @DefaultValue("30s") Duration reloadInterval,
    @DefaultValue("2") int evaluatorPoolSize,
    @DefaultValue("500ms") Duration evaluationTimeout,
    String nativeLibrary,
    String nativeLibrarySha256,
    @DefaultValue("50") int admissionPerSecond,
    @DefaultValue("100") int admissionBurst,
    @DefaultValue("32") int agentMaxConcurrent,
    @DefaultValue("32") int agentMaxWaiting,
    @DefaultValue("250ms") Duration agentMaxWait) {

  /** The bound constructor (the record has a shorter one for callers without capacity settings). */
  @ConstructorBinding
  public BrokerPolicyProperties {}

  /** The Phase 16 settings with the default agent capacity partition (32/32/250 ms). */
  public BrokerPolicyProperties(
      String trustFile,
      String bundleDirectory,
      Duration expansionDelay,
      Duration reloadInterval,
      int evaluatorPoolSize,
      Duration evaluationTimeout,
      String nativeLibrary,
      String nativeLibrarySha256,
      int admissionPerSecond,
      int admissionBurst) {
    this(
        trustFile,
        bundleDirectory,
        expansionDelay,
        reloadInterval,
        evaluatorPoolSize,
        evaluationTimeout,
        nativeLibrary,
        nativeLibrarySha256,
        admissionPerSecond,
        admissionBurst,
        32,
        32,
        Duration.ofMillis(250));
  }

  /** Minimum expansion delay outside DEV/CI. */
  public static final Duration MIN_PRODUCTION_DELAY = Duration.ofMinutes(15);
}
