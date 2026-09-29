package dev.fuzegate.policy.evaluator;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.policy.bundle.BundlePolicy;
import java.util.List;

/**
 * The company policies of one verified bundle, identified by the bundle digest. An evaluator
 * answers only for the digest it was asked about, so a restarted or stale evaluator can never
 * answer under different policies.
 *
 * @param digest bundle digest
 * @param policies the bundle's company policies (guards are added by the evaluator)
 */
public record LoadedPolicies(Digest digest, List<BundlePolicy> policies) {
  public LoadedPolicies {
    policies = List.copyOf(policies);
  }
}
