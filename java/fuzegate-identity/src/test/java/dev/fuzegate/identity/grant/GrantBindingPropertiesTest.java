package dev.fuzegate.identity.grant;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.identity.grant.GrantVerifier.Rejection;
import java.security.KeyPair;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C1: grant signature domains and bindings (INV-06, AT-APPR-02, AT-APPR-04, ADV-05,
 * ADV-06, AT-TASK-23), as properties over random envelopes rather than one sample.
 *
 * <ul>
 *   <li>Every approval-bound field, changed alone in the current state, voids the grant and is the
 *       only field named; the task's id, version, digest and lifecycle generation each count, and a
 *       change of environment is a change of contract (digest) or destination (action digest).
 *   <li>No change to the signed payload keeps a signature valid, and no byte change to a stored
 *       grant body yields a grant that verifies with the stored signature.
 *   <li>A signature made under any other FuzeGate domain, or by an unpinned key, is not a grant
 *       signature; one signature has exactly one accepted encoding.
 * </ul>
 *
 * A valid signature is never sufficient on its own: revocation, single use, ownership, task and
 * policy currency are checked by the database claim and the executor (see {@code
 * ExecutionChecksPropertiesTest} and {@code GrantReplayIT}).
 */
@Tag("INV-06")
@Tag("AT-APPR-02")
@Tag("ADV-05")
class GrantBindingPropertiesTest {

  private static final KeyPair KEYS = GrantSigning.generate();
  private static final GrantKeys.Signer SIGNER =
      new GrantKeys.Signer("grant-k1", KEYS.getPrivate());
  private static final GrantVerifier VERIFIER =
      new GrantVerifier(
          new GrantKeys.Trust(Map.of("grant-k1", KEYS.getPublic())), Duration.ofSeconds(10));
  private static final Instant ISSUED = SampleContracts.T0.plusSeconds(60);
  private static final Instant NOW = ISSUED.plusSeconds(30);

  private static Digest digest(String seed) {
    return Digests.of(
        DigestDomain.RECORD,
        dev.fuzegate.contracts.json.JsonObject.builder().put("s", seed).build());
  }

  private static ApprovalGrant grant(
      ApprovalEnvelope envelope, String id, String nonce, List<PrincipalId> approvers) {
    return new ApprovalGrant(
        new GrantId(id),
        envelope,
        envelope.digest(),
        approvers,
        nonce,
        ISSUED,
        ISSUED.plusSeconds(300));
  }

  private static ApprovalGrant grant(ApprovalEnvelope envelope) {
    List<PrincipalId> approvers =
        envelope.tier() == ApprovalTier.DUAL_CONTROL
            ? List.of(new PrincipalId("user-approver-01"), new PrincipalId("user-approver-02"))
            : List.of(new PrincipalId("user-approver-01"));
    return grant(envelope, "grant-c1-0001", "0123456789abcdef0123456789abcdef", approvers);
  }

  /** One approval-bound field and a change to it. */
  record Change(String field, UnaryOperator<ApprovalEnvelope> apply) {}

  private static ApprovalEnvelope rebuild(
      ActionId action,
      Digest actionDigest,
      ActionIdentity identity,
      TaskBindingRef task,
      MutableStateBinding state,
      EffectCeiling max,
      ExecutorId executor,
      ApprovalTier tier) {
    return new ApprovalEnvelope(action, actionDigest, identity, task, state, max, executor, tier);
  }

  private static ActionIdentity identity(
      ActionIdentity i, TenantId t, PrincipalId p, WorkloadId w, RunId r, List<WorkloadId> chain) {
    return new ActionIdentity(t, p, w, r, i.parentAction(), chain);
  }

  private static MutableStateBinding state(
      List<ResourceVersion> v, PolicyRef p, long risk, long kill, long gen) {
    return new MutableStateBinding(v, p, risk, kill, gen);
  }

  /** Every approval-bound field of the envelope with a change that makes it differ. */
  static List<Change> changes(String salt) {
    return List.of(
        new Change(
            "action_id",
            e ->
                rebuild(
                    new ActionId("act-" + salt),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "action_digest",
            e ->
                rebuild(
                    e.actionId(),
                    digest("action-" + salt),
                    e.identity(),
                    e.task(),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "identity.tenant",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    identity(
                        e.identity(),
                        new TenantId("tenant-" + salt),
                        e.identity().initiatingPrincipal(),
                        e.identity().workload(),
                        e.identity().run(),
                        e.identity().delegationChain()),
                    e.task(),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "identity.initiating_principal",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    identity(
                        e.identity(),
                        e.identity().tenant(),
                        new PrincipalId("user-" + salt),
                        e.identity().workload(),
                        e.identity().run(),
                        e.identity().delegationChain()),
                    e.task(),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "identity.workload",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    identity(
                        e.identity(),
                        e.identity().tenant(),
                        e.identity().initiatingPrincipal(),
                        new WorkloadId("wl-" + salt),
                        e.identity().run(),
                        e.identity().delegationChain()),
                    e.task(),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "identity.run",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    identity(
                        e.identity(),
                        e.identity().tenant(),
                        e.identity().initiatingPrincipal(),
                        e.identity().workload(),
                        new RunId("run-" + salt),
                        e.identity().delegationChain()),
                    e.task(),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "identity.delegation",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    identity(
                        e.identity(),
                        e.identity().tenant(),
                        e.identity().initiatingPrincipal(),
                        e.identity().workload(),
                        e.identity().run(),
                        List.of(new WorkloadId("wl-parent-" + salt))),
                    e.task(),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        // The task binding, one component at a time (cross-task replay, stale version, amendment).
        new Change(
            "task",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    new TaskBindingRef(
                        new TaskId("task-" + salt),
                        e.task().contractVersion(),
                        e.task().contractDigest()),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "task",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    new TaskBindingRef(
                        e.task().taskId(),
                        e.task().contractVersion() + 1,
                        e.task().contractDigest()),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "task",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    new TaskBindingRef(
                        e.task().taskId(), e.task().contractVersion(), digest("contract-" + salt)),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        // Environment: another environment is another contract (its digest) for the same task.
        new Change(
            "task",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    new TaskBindingRef(
                        e.task().taskId(),
                        e.task().contractVersion(),
                        digest("contract-PRODUCTION-" + salt)),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "state.task_lifecycle_generation",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    state(
                        e.state().resourceVersions(),
                        e.state().policy(),
                        e.state().riskRevision(),
                        e.state().killGeneration(),
                        e.state().taskLifecycleGeneration() + 1),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "state.resource_versions",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    state(
                        List.of(
                            new ResourceVersion(
                                new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
                                "v-" + salt)),
                        e.state().policy(),
                        e.state().riskRevision(),
                        e.state().killGeneration(),
                        e.state().taskLifecycleGeneration()),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "state.policy",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    state(
                        e.state().resourceVersions(),
                        new PolicyRef(
                            e.state().policy().bundleDigest(), e.state().policy().revision() + 1),
                        e.state().riskRevision(),
                        e.state().killGeneration(),
                        e.state().taskLifecycleGeneration()),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "state.policy",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    state(
                        e.state().resourceVersions(),
                        new PolicyRef(digest("bundle-" + salt), e.state().policy().revision()),
                        e.state().riskRevision(),
                        e.state().killGeneration(),
                        e.state().taskLifecycleGeneration()),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "state.risk_revision",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    state(
                        e.state().resourceVersions(),
                        e.state().policy(),
                        e.state().riskRevision() + 1,
                        e.state().killGeneration(),
                        e.state().taskLifecycleGeneration()),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "state.kill_generation",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    state(
                        e.state().resourceVersions(),
                        e.state().policy(),
                        e.state().riskRevision(),
                        e.state().killGeneration() + 1,
                        e.state().taskLifecycleGeneration()),
                    e.maxEffect(),
                    e.executor(),
                    e.tier())),
        new Change(
            "max_effect",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    e.state(),
                    new EffectCeiling(
                        Optional.of(
                            new Money(
                                e.maxEffect().maxAmount().map(Money::minorUnits).orElse(0L) + 1,
                                "USD")),
                        e.maxEffect().maxRecords(),
                        e.maxEffect().maxRecipients()),
                    e.executor(),
                    e.tier())),
        new Change(
            "max_effect",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    e.state(),
                    new EffectCeiling(
                        e.maxEffect().maxAmount(),
                        e.maxEffect().maxRecords(),
                        e.maxEffect().maxRecipients() + 1),
                    e.executor(),
                    e.tier())),
        new Change(
            "tier",
            e ->
                rebuild(
                    e.actionId(),
                    e.actionDigest(),
                    e.identity(),
                    e.task(),
                    e.state(),
                    e.maxEffect(),
                    e.executor(),
                    e.tier() == ApprovalTier.PRIVILEGED
                        ? ApprovalTier.USER_CONFIRMATION
                        : ApprovalTier.PRIVILEGED)));
  }

  /** A random, valid envelope. */
  @Provide
  Arbitrary<ApprovalEnvelope> envelopes() {
    Arbitrary<String> id =
        Arbitraries.strings()
            .withCharRange('a', 'z')
            .withCharRange('0', '9')
            .ofMinLength(1)
            .ofMaxLength(12);
    Arbitrary<ApprovalTier> tier =
        Arbitraries.of(
            ApprovalTier.USER_CONFIRMATION,
            ApprovalTier.PRIVILEGED,
            ApprovalTier.SEPARATION_OF_DUTIES);
    Arbitrary<Long> small = Arbitraries.longs().between(0, 1_000_000);
    return Combinators.combine(
            id,
            id,
            id,
            tier,
            small,
            small,
            Arbitraries.longs().between(1, 1_000_000),
            Arbitraries.longs().between(1, 100_000))
        .as(
            (a, t, v, tr, risk, kill, gen, amount) -> {
              ApprovalEnvelope base = SampleContracts.envelope();
              return new ApprovalEnvelope(
                  new ActionId("act-" + a),
                  digest("action-" + a),
                  base.identity(),
                  new TaskBindingRef(
                      new TaskId("task-" + t), 1 + (risk % 7), digest("contract-" + t)),
                  new MutableStateBinding(
                      List.of(
                          new ResourceVersion(
                              new ResourceRef(ResourceKind.ORDER, new ResourceId("order-" + a)),
                              "etag-" + v)),
                      new PolicyRef(digest("bundle-" + v), 1 + kill),
                      risk,
                      kill,
                      gen),
                  new EffectCeiling(Optional.of(new Money(amount, "USD")), 1, 1),
                  new ExecutorId("executor-" + t),
                  tr);
            });
  }

  /** Each approval-bound field, changed alone, voids the grant and is the only field named. */
  @Property(tries = 1_000, seed = "20260926501")
  @net.jqwik.api.Tag("AT-TASK-23")
  void everySingleBoundFieldChangeVoidsTheGrant(
      @ForAll("envelopes") ApprovalEnvelope bound, @ForAll @IntRange(min = 0, max = 19) int which) {
    SignedGrant signed = SIGNER.sign(grant(bound));
    assertThat(VERIFIER.verify(signed, bound, bound.executor(), NOW).valid()).isTrue();
    List<Change> all = changes("zz" + which);
    Change change = all.get(which % all.size());
    ApprovalEnvelope current = change.apply().apply(bound);
    GrantVerifier.Result result = VERIFIER.verify(signed, current, current.executor(), NOW);
    assertThat(result.rejection()).as(change.field()).contains(Rejection.BINDING_MISMATCH);
    assertThat(result.changedFields()).as(change.field()).containsExactly(change.field());
  }

  /** The executor field: the grant names its consumer; another executor is refused first. */
  @Property(tries = 300, seed = "20260926502")
  @net.jqwik.api.Tag("AT-APPR-04")
  void onlyTheNamedExecutorMayConsume(@ForAll("envelopes") ApprovalEnvelope bound) {
    SignedGrant signed = SIGNER.sign(grant(bound));
    ExecutorId other = new ExecutorId(bound.executor().value() + "-other");
    assertThat(VERIFIER.verify(signed, bound, other, NOW).rejection())
        .contains(Rejection.WRONG_EXECUTOR);
    ApprovalEnvelope retargeted =
        rebuild(
            bound.actionId(),
            bound.actionDigest(),
            bound.identity(),
            bound.task(),
            bound.state(),
            bound.maxEffect(),
            other,
            bound.tier());
    assertThat(VERIFIER.verify(signed, retargeted, other, NOW).rejection())
        .contains(Rejection.WRONG_EXECUTOR);
  }

  /** No change to any payload field keeps the signature valid (reused nonce, altered payload). */
  @Property(tries = 500, seed = "20260926503")
  @net.jqwik.api.Tag("ADV-06")
  void anyPayloadChangeBreaksTheSignature(
      @ForAll("envelopes") ApprovalEnvelope bound, @ForAll @IntRange(min = 0, max = 6) int which) {
    ApprovalGrant original = grant(bound);
    SignedGrant signed = SIGNER.sign(original);
    ApprovalEnvelope moved = changes("p").get(0).apply().apply(bound);
    ApprovalGrant altered =
        switch (which) {
          case 0 -> grant(bound, "grant-c1-0002", original.nonce(), original.approvers());
          case 1 ->
              grant(
                  bound,
                  original.id().value(),
                  "fedcba9876543210fedcba9876543210",
                  original.approvers());
          case 2 ->
              grant(
                  bound,
                  original.id().value(),
                  original.nonce(),
                  List.of(new PrincipalId("user-approver-99")));
          case 3 ->
              new ApprovalGrant(
                  original.id(),
                  bound,
                  bound.digest(),
                  original.approvers(),
                  original.nonce(),
                  ISSUED.minusSeconds(1),
                  original.expiresAt());
          case 4 ->
              new ApprovalGrant(
                  original.id(),
                  bound,
                  bound.digest(),
                  original.approvers(),
                  original.nonce(),
                  ISSUED,
                  original.expiresAt().plusSeconds(1));
          case 5 -> grant(moved, original.id().value(), original.nonce(), original.approvers());
          default ->
              new ApprovalGrant(
                  original.id(),
                  bound,
                  bound.digest(),
                  original.approvers(),
                  original.nonce(),
                  ISSUED,
                  ISSUED.plusSeconds(3_600));
        };
    SignedGrant forged = new SignedGrant(altered, signed.keyId(), signed.signature());
    ApprovalEnvelope current = altered.envelope();
    assertThat(VERIFIER.verify(forged, current, current.executor(), NOW).rejection())
        .as("payload change %d", which)
        .contains(Rejection.BAD_SIGNATURE);
  }

  /**
   * Any single byte change to the stored canonical grant body either fails the strict trusted parse
   * or yields a grant whose stored signature does not verify: an altered blob never passes.
   */
  @Property(tries = 3_000, seed = "20260926504")
  @net.jqwik.api.Tag("ADV-06")
  void noByteChangeToTheStoredBodyVerifies(
      @ForAll("envelopes") ApprovalEnvelope bound,
      @ForAll @IntRange(min = 0, max = 100_000) int position,
      @ForAll @IntRange(min = 1, max = 255) int xor) {
    SignedGrant signed = SIGNER.sign(grant(bound));
    byte[] body = CanonicalJson.bytes(signed.grant().toJson());
    body[position % body.length] ^= (byte) xor;
    ApprovalGrant parsed;
    try {
      parsed = Contracts.parseTrusted(body, ApprovalGrant.SCHEMA, ApprovalGrant::fromFields);
    } catch (ContractViolation | IllegalArgumentException e) {
      return;
    }
    if (parsed.equals(signed.grant())) {
      // A change the strict parser normalizes away cannot exist: canonical bytes are unique.
      throw new AssertionError("a different body parsed to the same grant");
    }
    SignedGrant stored = new SignedGrant(parsed, signed.keyId(), signed.signature());
    assertThat(
            VERIFIER
                .verify(stored, parsed.envelope(), parsed.envelope().executor(), NOW)
                .rejection())
        .contains(Rejection.BAD_SIGNATURE);
  }

  /** A signature over the same grant under any other FuzeGate domain is not a grant signature. */
  @Test
  @Tag("AT-ROOT-01")
  void noOtherDomainsSignatureVerifies() throws Exception {
    ApprovalEnvelope bound = SampleContracts.envelope();
    ApprovalGrant g = grant(bound);
    for (DigestDomain domain :
        EnumSet.complementOf(EnumSet.of(DigestDomain.APPROVAL_GRANT_SIGNATURE))) {
      Signature signer = Signature.getInstance("Ed25519");
      signer.initSign(KEYS.getPrivate());
      signer.update(Digests.signingInput(domain, g.toJson()));
      String signature = Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
      assertThat(GrantSigning.verify(g, signature, KEYS.getPublic())).as(domain.name()).isFalse();
    }
    // The raw canonical body without any domain is not a grant signature either.
    Signature raw = Signature.getInstance("Ed25519");
    raw.initSign(KEYS.getPrivate());
    raw.update(CanonicalJson.bytes(g.toJson()));
    assertThat(
            GrantSigning.verify(
                g,
                Base64.getUrlEncoder().withoutPadding().encodeToString(raw.sign()),
                KEYS.getPublic()))
        .isFalse();
  }

  /**
   * One signature has one accepted text: base64url without padding whose unused low bits are zero.
   * A variant spelling of the same 64 bytes (C1-D2) is refused.
   */
  @Property(tries = 300, seed = "20260926505")
  void aSignatureHasExactlyOneAcceptedEncoding(
      @ForAll("envelopes") ApprovalEnvelope bound,
      @ForAll @IntRange(min = 1, max = 15) int lowBits) {
    ApprovalGrant g = grant(bound);
    String signature = GrantSigning.sign(g, KEYS.getPrivate());
    assertThat(GrantSigning.verify(g, signature, KEYS.getPublic())).isTrue();
    String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    int last = alphabet.indexOf(signature.charAt(signature.length() - 1));
    String variant =
        signature.substring(0, signature.length() - 1) + alphabet.charAt(last ^ lowBits);
    assertThat(Base64.getUrlDecoder().decode(variant))
        .isEqualTo(Base64.getUrlDecoder().decode(signature));
    assertThat(GrantSigning.verify(g, variant, KEYS.getPublic())).isFalse();
    assertThat(GrantSigning.verify(g, signature + "==", KEYS.getPublic())).isFalse();
    assertThat(
            GrantSigning.verify(g, signature.replace('-', '+').replace('_', '/'), KEYS.getPublic()))
        .isEqualTo(signature.indexOf('-') < 0 && signature.indexOf('_') < 0);
  }

  /** A pinned-key set never accepts a key id it does not hold, or a stranger's key. */
  @Property(tries = 200, seed = "20260926506")
  void onlyPinnedKeysVerify(@ForAll("envelopes") ApprovalEnvelope bound) {
    ApprovalGrant g = grant(bound);
    SignedGrant unknown = new GrantKeys.Signer("grant-k2", KEYS.getPrivate()).sign(g);
    assertThat(VERIFIER.verify(unknown, bound, bound.executor(), NOW).rejection())
        .contains(Rejection.UNKNOWN_KEY);
    SignedGrant stranger =
        new GrantKeys.Signer("grant-k1", GrantSigning.generate().getPrivate()).sign(g);
    assertThat(VERIFIER.verify(stranger, bound, bound.executor(), NOW).rejection())
        .contains(Rejection.BAD_SIGNATURE);
  }
}
