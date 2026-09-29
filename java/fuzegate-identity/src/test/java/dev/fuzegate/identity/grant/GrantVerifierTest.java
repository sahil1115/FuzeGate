package dev.fuzegate.identity.grant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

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
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.GrantId;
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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Signed approval grants (INV-06, AT-APPR-02, FS-11): signature domain, pinned keys, lifetime with
 * skew, executor binding, and one-field-at-a-time binding to the current envelope.
 */
@Tag("INV-06")
class GrantVerifierTest {

  private static final Instant ISSUED = SampleContracts.T0.plusSeconds(60);
  private static final KeyPair KEYS = GrantSigning.generate();
  private static final GrantKeys.Trust TRUST =
      new GrantKeys.Trust(Map.of("grant-k1", KEYS.getPublic()));
  private static final GrantVerifier VERIFIER = new GrantVerifier(TRUST, Duration.ofSeconds(10));

  private static SignedGrant signed(ApprovalGrant grant) {
    return new GrantKeys.Signer("grant-k1", KEYS.getPrivate()).sign(grant);
  }

  private static ApprovalGrant grant(ApprovalEnvelope envelope) {
    return new ApprovalGrant(
        new GrantId("grant-0001"),
        envelope,
        envelope.digest(),
        List.of(new PrincipalId("user-approver-07")),
        "0123456789abcdef0123456789abcdef",
        ISSUED,
        ISSUED.plusSeconds(300));
  }

  @Test
  void aValidGrantForTheCurrentEnvelopeAndExecutorVerifies() {
    ApprovalEnvelope envelope = SampleContracts.envelope();
    GrantVerifier.Result result =
        VERIFIER.verify(
            signed(grant(envelope)), envelope, envelope.executor(), ISSUED.plusSeconds(5));
    assertThat(result.valid()).isTrue();
  }

  @Test
  void anyChangeToTheSignedPayloadBreaksTheSignature() {
    ApprovalEnvelope envelope = SampleContracts.envelope();
    SignedGrant original = signed(grant(envelope));
    List<ApprovalGrant> tampered =
        List.of(
            new ApprovalGrant(
                original.grant().id(),
                envelope,
                envelope.digest(),
                List.of(new PrincipalId("user-approver-08")),
                original.grant().nonce(),
                ISSUED,
                ISSUED.plusSeconds(300)),
            new ApprovalGrant(
                original.grant().id(),
                envelope,
                envelope.digest(),
                original.grant().approvers(),
                "ffffffffffffffffffffffffffffffff",
                ISSUED,
                ISSUED.plusSeconds(300)),
            new ApprovalGrant(
                original.grant().id(),
                envelope,
                envelope.digest(),
                original.grant().approvers(),
                original.grant().nonce(),
                ISSUED,
                ISSUED.plusSeconds(3_000)),
            new ApprovalGrant(
                new GrantId("grant-0002"),
                envelope,
                envelope.digest(),
                original.grant().approvers(),
                original.grant().nonce(),
                ISSUED,
                ISSUED.plusSeconds(300)));
    for (ApprovalGrant forged : tampered) {
      SignedGrant replay = new SignedGrant(forged, original.keyId(), original.signature());
      assertThat(
              VERIFIER
                  .verify(replay, envelope, envelope.executor(), ISSUED.plusSeconds(5))
                  .rejection())
          .contains(Rejection.BAD_SIGNATURE);
    }
  }

  @Test
  @Tag("AT-ROOT-01")
  void aSignatureUnderAnotherDomainOrKeyIsNotAGrantSignature() throws Exception {
    ApprovalEnvelope envelope = SampleContracts.envelope();
    ApprovalGrant grant = grant(envelope);
    Signature bundleSigner = Signature.getInstance("Ed25519");
    bundleSigner.initSign(KEYS.getPrivate());
    bundleSigner.update(Digests.signingInput(DigestDomain.POLICY_BUNDLE_SIGNATURE, grant.toJson()));
    String otherDomain =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bundleSigner.sign());
    assertThat(
            VERIFIER
                .verify(
                    new SignedGrant(grant, "grant-k1", otherDomain),
                    envelope,
                    envelope.executor(),
                    ISSUED)
                .rejection())
        .contains(Rejection.BAD_SIGNATURE);
    KeyPair stranger = GrantSigning.generate();
    SignedGrant byStranger = new GrantKeys.Signer("grant-k1", stranger.getPrivate()).sign(grant);
    assertThat(VERIFIER.verify(byStranger, envelope, envelope.executor(), ISSUED).rejection())
        .contains(Rejection.BAD_SIGNATURE);
    SignedGrant unknown = new GrantKeys.Signer("grant-k9", KEYS.getPrivate()).sign(grant);
    assertThat(VERIFIER.verify(unknown, envelope, envelope.executor(), ISSUED).rejection())
        .contains(Rejection.UNKNOWN_KEY);
    for (String malformed : List.of("", "AA==", "!!!", "A".repeat(86))) {
      assertThat(GrantSigning.verify(grant, malformed, KEYS.getPublic())).isFalse();
    }
  }

  @Test
  @Tag("FS-11")
  void lifetimeIsCheckedConservativelyAgainstSkew() {
    ApprovalEnvelope envelope = SampleContracts.envelope();
    SignedGrant signed = signed(grant(envelope));
    ExecutorId self = envelope.executor();
    assertThat(VERIFIER.verify(signed, envelope, self, ISSUED.plusSeconds(289)).valid()).isTrue();
    // Within the skew of the stated expiry the grant is already treated as expired.
    assertThat(VERIFIER.verify(signed, envelope, self, ISSUED.plusSeconds(291)).rejection())
        .contains(Rejection.EXPIRED);
    assertThat(VERIFIER.verify(signed, envelope, self, ISSUED.plusSeconds(301)).rejection())
        .contains(Rejection.EXPIRED);
    // A grant from the future means the clocks disagree: refuse.
    assertThat(VERIFIER.verify(signed, envelope, self, ISSUED.minusSeconds(11)).rejection())
        .contains(Rejection.NOT_YET_VALID);
    assertThatThrownBy(() -> new GrantVerifier(TRUST, Duration.ofMinutes(5)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  @Tag("AT-APPR-04")
  void onlyTheNamedExecutorMayUseTheGrant() {
    ApprovalEnvelope envelope = SampleContracts.envelope();
    assertThat(
            VERIFIER
                .verify(signed(grant(envelope)), envelope, new ExecutorId("executor-other"), ISSUED)
                .rejection())
        .contains(Rejection.WRONG_EXECUTOR);
  }

  /** AT-APPR-02: each bound field, changed alone in the current state, voids the grant. */
  @Test
  @Tag("AT-APPR-02")
  @Tag("AT-TASK-23")
  @Tag("ADV-05")
  void changingAnyBoundFieldVoidsTheGrantAndNamesTheField() {
    ApprovalEnvelope bound = SampleContracts.envelope();
    SignedGrant signed = signed(grant(bound));
    Map<String, UnaryOperator<ApprovalEnvelope>> changes = new LinkedHashMap<>();
    changes.put(
        "action_id",
        e ->
            with(
                e,
                new ActionId("act-other"),
                e.actionDigest(),
                e.identity(),
                e.task(),
                e.state(),
                e.maxEffect(),
                e.tier()));
    changes.put(
        "action_digest",
        e ->
            with(
                e,
                e.actionId(),
                new Digest("sha256:" + "9".repeat(64)),
                e.identity(),
                e.task(),
                e.state(),
                e.maxEffect(),
                e.tier()));
    changes.put(
        "identity.tenant", e -> identity(e, new TenantId("tenant-other"), null, null, null));
    changes.put(
        "identity.initiating_principal",
        e -> identity(e, null, new PrincipalId("user-other"), null, null));
    changes.put(
        "identity.workload", e -> identity(e, null, null, new WorkloadId("wl-other"), null));
    changes.put("identity.run", e -> identity(e, null, null, null, new RunId("run-other")));
    changes.put(
        "task",
        e ->
            with(
                e,
                e.actionId(),
                e.actionDigest(),
                e.identity(),
                new TaskBindingRef(new TaskId("task-other"), 1, e.task().contractDigest()),
                e.state(),
                e.maxEffect(),
                e.tier()));
    changes.put(
        "state.resource_versions",
        e ->
            state(
                e,
                new MutableStateBinding(
                    List.of(
                        new ResourceVersion(
                            new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
                            "etag-8")),
                    e.state().policy(),
                    e.state().riskRevision(),
                    e.state().killGeneration(),
                    e.state().taskLifecycleGeneration())));
    changes.put(
        "state.policy",
        e ->
            state(
                e,
                new MutableStateBinding(
                    e.state().resourceVersions(),
                    new PolicyRef(
                        e.state().policy().bundleDigest(), e.state().policy().revision() + 1),
                    e.state().riskRevision(),
                    e.state().killGeneration(),
                    e.state().taskLifecycleGeneration())));
    changes.put(
        "state.risk_revision",
        e ->
            state(
                e,
                new MutableStateBinding(
                    e.state().resourceVersions(),
                    e.state().policy(),
                    e.state().riskRevision() + 1,
                    e.state().killGeneration(),
                    e.state().taskLifecycleGeneration())));
    changes.put(
        "state.kill_generation",
        e ->
            state(
                e,
                new MutableStateBinding(
                    e.state().resourceVersions(),
                    e.state().policy(),
                    e.state().riskRevision(),
                    e.state().killGeneration() + 1,
                    e.state().taskLifecycleGeneration())));
    changes.put(
        "state.task_lifecycle_generation",
        e ->
            state(
                e,
                new MutableStateBinding(
                    e.state().resourceVersions(),
                    e.state().policy(),
                    e.state().riskRevision(),
                    e.state().killGeneration(),
                    e.state().taskLifecycleGeneration() + 1)));
    changes.put(
        "max_effect",
        e ->
            with(
                e,
                e.actionId(),
                e.actionDigest(),
                e.identity(),
                e.task(),
                e.state(),
                new EffectCeiling(Optional.of(SampleContracts.usd(2_600)), 1, 0),
                e.tier()));
    changes.put(
        "tier",
        e ->
            with(
                e,
                e.actionId(),
                e.actionDigest(),
                e.identity(),
                e.task(),
                e.state(),
                e.maxEffect(),
                ApprovalTier.DUAL_CONTROL));
    for (Map.Entry<String, UnaryOperator<ApprovalEnvelope>> change : changes.entrySet()) {
      ApprovalEnvelope current = change.getValue().apply(bound);
      GrantVerifier.Result result = VERIFIER.verify(signed, current, bound.executor(), ISSUED);
      assertThat(result.rejection()).as(change.getKey()).contains(Rejection.BINDING_MISMATCH);
      assertThat(result.changedFields()).as(change.getKey()).containsExactly(change.getKey());
    }
  }

  @Test
  void keyFilesRoundTripAndATrustFileNeverHoldsPrivateKeys(@TempDir Path dir) throws Exception {
    Path signer = dir.resolve("signer.json");
    Path trust = dir.resolve("trust.json");
    Files.writeString(signer, GrantKeys.signerDocument("grant-k1", KEYS.getPrivate()));
    Files.writeString(trust, GrantKeys.trustDocument(Map.of("grant-k1", KEYS.getPublic())));
    ApprovalEnvelope envelope = SampleContracts.envelope();
    SignedGrant signed = GrantKeys.loadSigner(signer).sign(grant(envelope));
    assertThat(
            new GrantVerifier(GrantKeys.loadTrust(trust), Duration.ZERO)
                .verify(signed, envelope, envelope.executor(), ISSUED)
                .valid())
        .isTrue();
    assertThatThrownBy(() -> GrantKeys.loadTrust(signer)).isInstanceOf(RuntimeException.class);
    assertThat(signed.toString()).doesNotContain(signed.signature());
    assertThat(GrantKeys.loadSigner(signer).toString()).doesNotContain("private");
  }

  private static ApprovalEnvelope with(
      ApprovalEnvelope e,
      ActionId action,
      Digest digest,
      ActionIdentity identity,
      TaskBindingRef task,
      MutableStateBinding state,
      EffectCeiling max,
      ApprovalTier tier) {
    return new ApprovalEnvelope(action, digest, identity, task, state, max, e.executor(), tier);
  }

  private static ApprovalEnvelope state(ApprovalEnvelope e, MutableStateBinding state) {
    return with(
        e, e.actionId(), e.actionDigest(), e.identity(), e.task(), state, e.maxEffect(), e.tier());
  }

  private static ApprovalEnvelope identity(
      ApprovalEnvelope e, TenantId tenant, PrincipalId principal, WorkloadId workload, RunId run) {
    ActionIdentity i = e.identity();
    return with(
        e,
        e.actionId(),
        e.actionDigest(),
        new ActionIdentity(
            tenant == null ? i.tenant() : tenant,
            principal == null ? i.initiatingPrincipal() : principal,
            workload == null ? i.workload() : workload,
            run == null ? i.run() : run,
            i.parentAction(),
            i.delegationChain()),
        e.task(),
        e.state(),
        e.maxEffect(),
        e.tier());
  }
}
