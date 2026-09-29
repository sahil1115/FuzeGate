package dev.fuzegate.broker.policy;

import dev.fuzegate.policy.bundle.BundleTrust;
import dev.fuzegate.policy.bundle.BundleVerifier;
import dev.fuzegate.policy.bundle.PolicyActivation;
import dev.fuzegate.policy.bundle.SignedPolicyBundle;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.decision.PolicyDecisionPoint;
import dev.fuzegate.policy.evaluator.EvaluatorSettings;
import dev.fuzegate.policy.evaluator.ProcessEvaluator;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The broker's policy runtime: pinned trust, the out-of-process evaluator pool, the activation
 * controller over the signed bundle directory, and the decision point. The directory is re-read on
 * a fixed interval; its files are untrusted until verified. Logs carry counts and stable reasons
 * only, never policy text or key material.
 */
public final class PolicyRuntime implements AutoCloseable {

  static final int MAX_BUNDLE_FILES = 64;

  private static final Logger LOG = LoggerFactory.getLogger(PolicyRuntime.class);

  private final Path bundleDirectory;
  private final ProcessEvaluator evaluator;
  private final PolicyActivation activation;
  private final PolicyDecisionPoint decisions;
  private final ScheduledExecutorService reloads;

  public PolicyRuntime(
      BrokerPolicyProperties properties, PolicyActivation.Ledger ledger, Clock clock) {
    this.bundleDirectory = Path.of(properties.bundleDirectory());
    BundleTrust trust = BundleTrust.load(Path.of(properties.trustFile()));
    this.evaluator =
        new ProcessEvaluator(
            EvaluatorSettings.forCurrentJvm(
                Optional.ofNullable(properties.nativeLibrary()).map(Path::of),
                Optional.ofNullable(properties.nativeLibrarySha256()),
                properties.evaluatorPoolSize(),
                properties.evaluationTimeout()));
    this.activation =
        new PolicyActivation(
            new BundleVerifier(trust), ledger, evaluator, properties.expansionDelay(), clock);
    this.decisions = new PolicyDecisionPoint(CapabilityRegistry.PILOT, activation, evaluator);
    this.reloads =
        Executors.newSingleThreadScheduledExecutor(
            r -> {
              Thread t = new Thread(r, "policy-bundle-reload");
              t.setDaemon(true);
              return t;
            });
    // Activate before the API takes traffic; until then, and whenever nothing is active, every
    // request is denied (POLICY_UNAVAILABLE).
    refreshQuietly();
    long interval = properties.reloadInterval().toMillis();
    // refreshQuietly never throws, so the periodic task is never cancelled by an exception.
    var _ =
        reloads.scheduleWithFixedDelay(
            this::refreshQuietly, interval, interval, TimeUnit.MILLISECONDS);
  }

  public PolicyDecisionPoint decisions() {
    return decisions;
  }

  /** Whether at least one verified bundle is active and an evaluator can be reached. */
  public boolean ready() {
    return activation.anyActive();
  }

  /** Re-reads the bundle directory now (also used by tests to avoid waiting for the interval). */
  public PolicyActivation.Report refresh() {
    PolicyActivation.Report report = activation.refresh(readBundles());
    if (!report.activated().isEmpty() || !report.rejected().isEmpty()) {
      LOG.info(
          "policy bundles: activated={} pending={} rejected={}",
          report.activated(),
          report.pending(),
          report.rejected());
    }
    return report;
  }

  private void refreshQuietly() {
    try {
      refresh();
    } catch (RuntimeException e) {
      // Keep the current activation; a failed refresh never widens anything.
      LOG.warn("policy bundle refresh failed: {}", e.getClass().getSimpleName());
    }
  }

  /**
   * Reads at most {@link #MAX_BUNDLE_FILES} {@code *.json} files of at most the bundle size limit.
   * Mounted secrets and config maps are symlinks; a link is followed only when its real path stays
   * inside the bundle directory.
   */
  List<byte[]> readBundles() {
    List<byte[]> files = new ArrayList<>();
    Path root;
    try {
      root = bundleDirectory.toRealPath();
    } catch (IOException e) {
      LOG.warn("policy bundle directory is not readable");
      return files;
    }
    try (Stream<Path> entries = Files.list(root)) {
      for (Path entry : entries.sorted().toList()) {
        String name = entry.getFileName().toString();
        if (name.startsWith(".") || !name.endsWith(".json")) {
          continue;
        }
        if (files.size() >= MAX_BUNDLE_FILES) {
          LOG.warn("policy bundle directory holds more than {} bundles", MAX_BUNDLE_FILES);
          break;
        }
        Path real = entry.toRealPath();
        if (!real.startsWith(root)
            || !Files.isRegularFile(real)
            || Files.size(real) > SignedPolicyBundle.LIMITS.maxBytes()) {
          continue;
        }
        files.add(Files.readAllBytes(real));
      }
    } catch (IOException e) {
      LOG.warn("policy bundle directory could not be listed");
    }
    return files;
  }

  @Override
  public void close() {
    reloads.shutdownNow();
    evaluator.close();
  }
}
