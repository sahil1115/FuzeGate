package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.policy.evaluator.LoadedPolicies;
import java.time.Instant;

/**
 * The bundle currently active for one tenant and environment.
 *
 * @param verified the verified bundle
 * @param activatedAt when it became active
 */
public record ActivePolicy(VerifiedBundle verified, Instant activatedAt) {

  public PolicyBundle bundle() {
    return verified.bundle();
  }

  public LoadedPolicies loaded() {
    return new LoadedPolicies(verified.digest(), verified.bundle().policies());
  }

  /** The bundle digest and revision recorded with every decision made under it. */
  public PolicyRef ref() {
    return new PolicyRef(verified.digest(), verified.bundle().revision());
  }

  /** Usable only inside its validity window; a stale bundle denies everything. */
  public boolean usableAt(Instant now) {
    return !now.isBefore(bundle().notBefore()) && now.isBefore(bundle().expiresAt());
  }
}
