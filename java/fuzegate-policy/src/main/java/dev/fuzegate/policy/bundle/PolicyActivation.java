package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.policy.bundle.ChangeClassifier.ChangeClass;
import dev.fuzegate.policy.evaluator.EvaluationResult;
import dev.fuzegate.policy.evaluator.PolicyEvaluator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Activates verified bundles per tenant and environment (ADR-0009).
 *
 * <ul>
 *   <li><b>Anti-rollback.</b> A durable ledger records every activation with a strictly increasing
 *       revision; a lower revision is refused (ROLLBACK), a different bundle with the active
 *       revision is refused (EQUIVOCATION). After a restart the ledger's revision, not the files on
 *       disk, decides what is active; if that exact bundle is no longer present and valid, the
 *       tenant and environment have no policy and every request is denied.
 *   <li><b>Expansion vs narrowing.</b> A provably narrowing change ({@link ChangeClassifier})
 *       activates immediately. Anything else, including the first bundle, needs an independent
 *       REVIEWER signature and waits until the configured delay has passed since the ledger first
 *       saw it (ledger clock).
 *   <li><b>Atomic activation.</b> The policies are compiled and schema-validated by the evaluator
 *       first; only then is the activation recorded and the in-memory map swapped in one step. A
 *       request sees either the old or the new bundle, never a mixture.
 * </ul>
 *
 * There is no break-glass path here or anywhere a workload can reach (deferred to Phase 18).
 */
public final class PolicyActivation implements PolicySource {

  /** Durable activation state (PostgreSQL in the broker). */
  public interface Ledger {
    /** The highest recorded activation for this tenant and environment. */
    Optional<Activation> current(TenantId tenant, Environment environment);

    /** Records first sight of a pending bundle; returns when it was first seen (ledger clock). */
    Instant stage(TenantId tenant, Environment environment, long revision, Digest digest);

    /** Records an activation; false when a concurrent writer already recorded this or higher. */
    boolean record(Activation activation);

    /** The ledger's clock, used for activation delays. */
    Instant now();
  }

  /**
   * One recorded activation.
   *
   * @param tenant tenant
   * @param environment environment
   * @param revision bundle revision
   * @param digest bundle digest
   * @param change how the change was classified
   */
  public record Activation(
      TenantId tenant, Environment environment, long revision, Digest digest, ChangeClass change) {}

  /**
   * What one refresh did; for logs and tests. Never contains key material or policy text.
   *
   * @param activated tenant/environment keys that activated a new revision
   * @param pending keys with a newer bundle waiting for its delay or not-before time
   * @param rejected rejection reasons observed
   */
  public record Report(
      List<String> activated, List<String> pending, List<BundleRejection> rejected) {}

  private record Key(TenantId tenant, Environment environment) {
    @Override
    public String toString() {
      return tenant.value() + "/" + environment.wire();
    }
  }

  private final BundleVerifier verifier;
  private final Ledger ledger;
  private final PolicyEvaluator evaluator;
  private final Duration expansionDelay;
  private final Clock clock;
  private final AtomicReference<Map<Key, ActivePolicy>> active = new AtomicReference<>(Map.of());

  public PolicyActivation(
      BundleVerifier verifier,
      Ledger ledger,
      PolicyEvaluator evaluator,
      Duration expansionDelay,
      Clock clock) {
    if (expansionDelay.isNegative()) {
      throw new IllegalArgumentException("expansion delay must not be negative");
    }
    this.verifier = verifier;
    this.ledger = ledger;
    this.evaluator = evaluator;
    this.expansionDelay = expansionDelay;
    this.clock = clock;
  }

  @Override
  public Optional<ActivePolicy> active(TenantId tenant, Environment environment) {
    return Optional.ofNullable(active.get().get(new Key(tenant, environment)));
  }

  /** Whether any bundle is active (used for the POLICY_EVALUATOR dependency state). */
  public boolean anyActive() {
    return !active.get().isEmpty();
  }

  /**
   * Re-reads the given bundle files and applies the activation rules. Safe to call repeatedly; the
   * files are untrusted until verified.
   */
  public synchronized Report refresh(List<byte[]> files) {
    Instant now = clock.instant();
    List<BundleRejection> rejected = new ArrayList<>();
    Map<Key, List<VerifiedBundle>> byKey = new HashMap<>();
    for (byte[] file : files) {
      try {
        VerifiedBundle verified = verifier.verify(file, now);
        byKey
            .computeIfAbsent(
                new Key(verified.bundle().tenant(), verified.bundle().environment()),
                k -> new ArrayList<>())
            .add(verified);
      } catch (BundleRejectedException e) {
        rejected.add(e.reason());
      }
    }

    Map<Key, ActivePolicy> next = new HashMap<>(active.get());
    // A key with no verifiable file left keeps nothing: its recorded bundle is gone or expired.
    next.keySet().retainAll(byKey.keySet());
    List<String> activated = new ArrayList<>();
    List<String> pending = new ArrayList<>();
    for (Map.Entry<Key, List<VerifiedBundle>> entry : byKey.entrySet()) {
      Key key = entry.getKey();
      List<VerifiedBundle> candidates = new ArrayList<>(entry.getValue());
      candidates.sort(
          Comparator.comparingLong((VerifiedBundle v) -> v.bundle().revision()).reversed());
      Optional<Activation> recorded = ledger.current(key.tenant(), key.environment());

      Optional<VerifiedBundle> current = Optional.empty();
      if (recorded.isPresent()) {
        Activation a = recorded.get();
        current = candidates.stream().filter(v -> v.digest().equals(a.digest())).findFirst();
        for (VerifiedBundle v : candidates) {
          if (v.bundle().revision() < a.revision()) {
            rejected.add(BundleRejection.ROLLBACK);
          } else if (v.bundle().revision() == a.revision() && !v.digest().equals(a.digest())) {
            rejected.add(BundleRejection.EQUIVOCATION);
          }
        }
        if (current.isEmpty()) {
          next.remove(key);
        } else if (!sameDigest(next.get(key), current.get())) {
          if (prepared(current.get(), rejected)) {
            next.put(key, new ActivePolicy(current.get(), now));
          } else {
            next.remove(key);
          }
        }
      }

      long floor = recorded.map(Activation::revision).orElse(0L);
      Optional<VerifiedBundle> newest =
          candidates.stream().filter(v -> v.bundle().revision() > floor).findFirst();
      if (newest.isEmpty()) {
        continue;
      }
      VerifiedBundle candidate = newest.get();
      if (now.isBefore(candidate.bundle().notBefore())) {
        pending.add(key.toString());
        continue;
      }
      ChangeClass change =
          current
              .map(c -> ChangeClassifier.classify(c.bundle(), candidate.bundle()))
              .orElse(ChangeClass.EXPANSION);
      if (change == ChangeClass.EXPANSION) {
        if (!candidate.reviewed()) {
          rejected.add(BundleRejection.EXPANSION_UNREVIEWED);
          continue;
        }
        Instant firstSeen =
            ledger.stage(
                key.tenant(), key.environment(), candidate.bundle().revision(), candidate.digest());
        if (ledger.now().isBefore(firstSeen.plus(expansionDelay))) {
          pending.add(key.toString());
          continue;
        }
      }
      if (!prepared(candidate, rejected)) {
        continue;
      }
      boolean recordedNow =
          ledger.record(
              new Activation(
                  key.tenant(),
                  key.environment(),
                  candidate.bundle().revision(),
                  candidate.digest(),
                  change));
      if (recordedNow) {
        next.put(key, new ActivePolicy(candidate, now));
        activated.add(key.toString());
      }
    }
    active.set(Map.copyOf(next));
    return new Report(List.copyOf(activated), List.copyOf(pending), List.copyOf(rejected));
  }

  private boolean prepared(VerifiedBundle bundle, List<BundleRejection> rejected) {
    Optional<EvaluationResult.Failure> failure =
        evaluator.prepare(new ActivePolicy(bundle, clock.instant()).loaded());
    if (failure.isEmpty()) {
      return true;
    }
    rejected.add(
        failure.get() == EvaluationResult.Failure.INVALID_POLICIES
            ? BundleRejection.INVALID_POLICIES
            : BundleRejection.EVALUATOR_UNAVAILABLE);
    return false;
  }

  private static boolean sameDigest(ActivePolicy active, VerifiedBundle bundle) {
    return active != null && active.verified().digest().equals(bundle.digest());
  }
}
