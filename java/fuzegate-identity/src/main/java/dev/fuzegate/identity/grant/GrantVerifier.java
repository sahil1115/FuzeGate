package dev.fuzegate.identity.grant;

import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.model.ExecutorId;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Verifies a signed grant for one consumer immediately before use (INV-06, AT-APPR-02). In order:
 * the key id is pinned, the Ed25519 signature is valid, the grant is inside its lifetime even
 * allowing for clock skew (a grant whose safety cannot be established is refused, FS-11), the
 * consumer is the executor the grant names, and the grant binds exactly the envelope rebuilt from
 * current trusted state. Any single changed field (action, target version, amount, recipient,
 * policy, risk, kill or task generation, task binding, executor, tier) voids it; the changed field
 * names are reported for trusted evidence only.
 *
 * <p>A valid signature alone never suffices: single use, revocation and task currency are checked
 * by the atomic database claim ({@code fuzegate.claim_approval_grant}).
 */
public final class GrantVerifier {

  /** Rejection reasons. */
  public enum Rejection {
    UNKNOWN_KEY,
    BAD_SIGNATURE,
    NOT_YET_VALID,
    EXPIRED,
    WRONG_EXECUTOR,
    BINDING_MISMATCH
  }

  /**
   * Verification result.
   *
   * @param rejection empty when the grant may be claimed
   * @param changedFields envelope fields that differ from the current state
   */
  public record Result(Optional<Rejection> rejection, List<String> changedFields) {
    public Result {
      Objects.requireNonNull(rejection);
      changedFields = List.copyOf(changedFields);
    }

    public boolean valid() {
      return rejection.isEmpty();
    }

    static Result reject(Rejection rejection) {
      return new Result(Optional.of(rejection), List.of());
    }
  }

  public static final Duration MAX_SKEW = Duration.ofSeconds(30);

  private final GrantKeys.Trust trust;
  private final Duration skew;

  public GrantVerifier(GrantKeys.Trust trust, Duration skew) {
    this.trust = Objects.requireNonNull(trust);
    if (skew.isNegative() || skew.compareTo(MAX_SKEW) > 0) {
      throw new IllegalArgumentException("skew");
    }
    this.skew = skew;
  }

  public Result verify(SignedGrant signed, ApprovalEnvelope current, ExecutorId self, Instant now) {
    Optional<PublicKey> key = trust.key(signed.keyId());
    if (key.isEmpty()) {
      return Result.reject(Rejection.UNKNOWN_KEY);
    }
    ApprovalGrant grant = signed.grant();
    if (!GrantSigning.verify(grant, signed.signature(), key.get())) {
      return Result.reject(Rejection.BAD_SIGNATURE);
    }
    if (grant.issuedAt().isAfter(now.plus(skew))) {
      return Result.reject(Rejection.NOT_YET_VALID);
    }
    // Conservative: a grant is treated as expired `skew` before its stated expiry.
    if (!now.plus(skew).isBefore(grant.expiresAt())) {
      return Result.reject(Rejection.EXPIRED);
    }
    if (!grant.envelope().executor().equals(self)) {
      return Result.reject(Rejection.WRONG_EXECUTOR);
    }
    if (!grant.binds(current)) {
      return new Result(Optional.of(Rejection.BINDING_MISMATCH), diff(grant.envelope(), current));
    }
    return new Result(Optional.empty(), List.of());
  }

  /** Names of the envelope fields that differ. */
  public static List<String> diff(ApprovalEnvelope bound, ApprovalEnvelope current) {
    List<String> out = new ArrayList<>();
    add(out, "action_id", bound.actionId(), current.actionId());
    add(out, "action_digest", bound.actionDigest(), current.actionDigest());
    add(out, "identity.tenant", bound.identity().tenant(), current.identity().tenant());
    add(
        out,
        "identity.initiating_principal",
        bound.identity().initiatingPrincipal(),
        current.identity().initiatingPrincipal());
    add(out, "identity.workload", bound.identity().workload(), current.identity().workload());
    add(out, "identity.run", bound.identity().run(), current.identity().run());
    add(
        out,
        "identity.delegation",
        List.of(bound.identity().parentAction(), bound.identity().delegationChain()),
        List.of(current.identity().parentAction(), current.identity().delegationChain()));
    add(out, "task", bound.task(), current.task());
    add(
        out,
        "state.resource_versions",
        bound.state().resourceVersions(),
        current.state().resourceVersions());
    add(out, "state.policy", bound.state().policy(), current.state().policy());
    add(out, "state.risk_revision", bound.state().riskRevision(), current.state().riskRevision());
    add(out, "state.reply_binding", bound.state().replyBinding(), current.state().replyBinding());
    add(
        out,
        "state.kill_generation",
        bound.state().killGeneration(),
        current.state().killGeneration());
    add(
        out,
        "state.task_lifecycle_generation",
        bound.state().taskLifecycleGeneration(),
        current.state().taskLifecycleGeneration());
    add(out, "max_effect", bound.maxEffect(), current.maxEffect());
    add(out, "executor", bound.executor(), current.executor());
    add(out, "tier", bound.tier(), current.tier());
    return List.copyOf(out);
  }

  private static void add(List<String> out, String name, Object bound, Object current) {
    if (!Objects.equals(bound, current)) {
      out.add(name);
    }
  }
}
