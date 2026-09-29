package dev.fuzegate.policy;

import static dev.fuzegate.policy.PolicyTestKit.ACME;
import static dev.fuzegate.policy.PolicyTestKit.T0;
import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.policy.PolicyTestKit.MemoryLedger;
import dev.fuzegate.policy.PolicyTestKit.MutableClock;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.BundleRejection;
import dev.fuzegate.policy.bundle.BundleVerifier;
import dev.fuzegate.policy.bundle.ChangeClassifier;
import dev.fuzegate.policy.bundle.ChangeClassifier.ChangeClass;
import dev.fuzegate.policy.bundle.ObligationRule;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyActivation;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.PolicyEffect;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Anti-rollback, review/delay for expansion, immediate narrowing and atomic activation. */
@Tag("AT-ROOT-02")
class PolicyActivationTest {

  private static final Duration DELAY = Duration.ofHours(1);

  private final PolicyTestKit kit = new PolicyTestKit();
  private final MutableClock clock = new MutableClock(T0);
  private final MemoryLedger ledger = new MemoryLedger(clock);
  private final PolicyTestKit.InProcessEvaluator evaluator = new PolicyTestKit.InProcessEvaluator();

  private PolicyActivation activation() {
    return new PolicyActivation(new BundleVerifier(kit.trust), ledger, evaluator, DELAY, clock);
  }

  private static PolicyBundle variant(
      long revision, List<BundlePolicy> policies, List<ObligationRule> obligations) {
    PolicyBundle base = PolicyTestKit.baseline(revision);
    return new PolicyBundle(
        base.bundleId(),
        ACME,
        Environment.SANDBOX,
        revision,
        base.schemaDigest(),
        base.issuedAt(),
        base.notBefore(),
        base.expiresAt(),
        policies,
        obligations);
  }

  private static final BundlePolicy FORBID_GOODWILL_ORDERS =
      new BundlePolicy(
          "emergency-forbid-refunds",
          PolicyEffect.FORBID,
          "forbid (principal, action == FuzeGate::Action::\"refund.create\", resource);");

  private static final BundlePolicy PERMIT_EVERYTHING =
      new BundlePolicy(
          "permit-everything", PolicyEffect.PERMIT, "permit (principal, action, resource);");

  @Test
  void theFirstBundleNeedsAReviewerAndTheDelay() {
    PolicyActivation activation = activation();
    PolicyBundle v1 = PolicyTestKit.baseline(1);

    PolicyActivation.Report unreviewed =
        activation.refresh(List.of(kit.authorSigned(v1).toBytes()));
    assertThat(unreviewed.rejected()).containsExactly(BundleRejection.EXPANSION_UNREVIEWED);
    assertThat(activation.active(ACME, Environment.SANDBOX)).isEmpty();

    byte[] reviewed = kit.reviewed(v1).toBytes();
    assertThat(activation.refresh(List.of(reviewed)).pending())
        .containsExactly("tenant-acme/SANDBOX");
    assertThat(activation.active(ACME, Environment.SANDBOX)).isEmpty();

    clock.advance(DELAY.minusSeconds(1));
    assertThat(activation.refresh(List.of(reviewed)).activated()).isEmpty();
    clock.advance(Duration.ofSeconds(1));
    assertThat(activation.refresh(List.of(reviewed)).activated())
        .containsExactly("tenant-acme/SANDBOX");
    assertThat(activation.active(ACME, Environment.SANDBOX).orElseThrow().ref().revision())
        .isEqualTo(1);
    assertThat(ledger.activations)
        .extracting(PolicyActivation.Activation::change)
        .containsExactly(ChangeClass.EXPANSION);
  }

  private PolicyActivation activeAtRevisionOne(List<byte[]> files) {
    PolicyActivation activation = activation();
    files.add(kit.reviewed(PolicyTestKit.baseline(1)).toBytes());
    activation.refresh(files);
    clock.advance(DELAY);
    activation.refresh(files);
    assertThat(activation.active(ACME, Environment.SANDBOX)).isPresent();
    return activation;
  }

  @Test
  void emergencyNarrowingIsImmediateAndNeedsNoReviewer() {
    List<byte[]> files = new ArrayList<>();
    PolicyActivation activation = activeAtRevisionOne(files);
    List<BundlePolicy> narrowed = new ArrayList<>(PilotBaseline.POLICIES);
    narrowed.add(FORBID_GOODWILL_ORDERS);
    PolicyBundle v2 = variant(2, narrowed, PilotBaseline.OBLIGATIONS);
    assertThat(ChangeClassifier.classify(PolicyTestKit.baseline(1), v2))
        .isEqualTo(ChangeClass.NARROWING);
    files.add(kit.authorSigned(v2).toBytes());
    assertThat(activation.refresh(files).activated()).containsExactly("tenant-acme/SANDBOX");
    assertThat(activation.active(ACME, Environment.SANDBOX).orElseThrow().ref().revision())
        .isEqualTo(2);
  }

  @Test
  void expansionWaitsForReviewAndDelayWhileTheOldBundleStaysActive() {
    List<byte[]> files = new ArrayList<>();
    PolicyActivation activation = activeAtRevisionOne(files);
    List<BundlePolicy> widened = new ArrayList<>(PilotBaseline.POLICIES);
    widened.add(PERMIT_EVERYTHING);
    PolicyBundle v2 = variant(2, widened, PilotBaseline.OBLIGATIONS);

    files.add(kit.authorSigned(v2).toBytes());
    assertThat(activation.refresh(files).rejected()).contains(BundleRejection.EXPANSION_UNREVIEWED);
    files.removeLast();
    files.add(kit.reviewed(v2).toBytes());
    assertThat(activation.refresh(files).pending()).containsExactly("tenant-acme/SANDBOX");
    assertThat(activation.active(ACME, Environment.SANDBOX).orElseThrow().ref().revision())
        .isEqualTo(1);
    clock.advance(DELAY);
    assertThat(activation.refresh(files).activated()).containsExactly("tenant-acme/SANDBOX");
    assertThat(activation.active(ACME, Environment.SANDBOX).orElseThrow().ref().revision())
        .isEqualTo(2);
  }

  @Test
  void removingAnObligationOrAPolicyOrExtendingValidityIsAnExpansion() {
    PolicyBundle v1 = PolicyTestKit.baseline(1);
    List<ObligationRule> fewer = new ArrayList<>(PilotBaseline.OBLIGATIONS);
    fewer.removeIf(r -> r.id().equals("refund-dual-control"));
    assertThat(ChangeClassifier.classify(v1, variant(2, PilotBaseline.POLICIES, fewer)))
        .isEqualTo(ChangeClass.EXPANSION);

    List<BundlePolicy> noCeiling = new ArrayList<>(PilotBaseline.POLICIES);
    noCeiling.remove(PilotBaseline.FORBID_REFUND_OVER_CEILING);
    assertThat(ChangeClassifier.classify(v1, variant(2, noCeiling, PilotBaseline.OBLIGATIONS)))
        .isEqualTo(ChangeClass.EXPANSION);

    // Same id, edited text (e.g. a raised ceiling) is not narrowing.
    List<BundlePolicy> edited = new ArrayList<>(PilotBaseline.POLICIES);
    edited.remove(PilotBaseline.FORBID_REFUND_OVER_CEILING);
    edited.add(
        new BundlePolicy(
            PilotBaseline.FORBID_REFUND_OVER_CEILING.id(),
            PolicyEffect.FORBID,
            PilotBaseline.FORBID_REFUND_OVER_CEILING.text().replace("10000", "900000")));
    assertThat(ChangeClassifier.classify(v1, variant(2, edited, PilotBaseline.OBLIGATIONS)))
        .isEqualTo(ChangeClass.EXPANSION);

    PolicyBundle longer =
        PilotBaseline.bundle(ACME, Environment.SANDBOX, 2, T0, Duration.ofDays(8));
    assertThat(ChangeClassifier.classify(v1, longer)).isEqualTo(ChangeClass.EXPANSION);

    // A new base rule could enable an operation that previously failed OBLIGATIONS_MISSING.
    List<ObligationRule> withoutReplyBase = new ArrayList<>(PilotBaseline.OBLIGATIONS);
    withoutReplyBase.removeIf(r -> r.id().equals("customer-reply-base"));
    PolicyBundle noReply = variant(1, PilotBaseline.POLICIES, withoutReplyBase);
    assertThat(
            ChangeClassifier.classify(
                noReply, variant(2, PilotBaseline.POLICIES, PilotBaseline.OBLIGATIONS)))
        .isEqualTo(ChangeClass.EXPANSION);

    // Adding a stricter threshold rule to an operation that has a base rule is narrowing.
    List<ObligationRule> stricter = new ArrayList<>(PilotBaseline.OBLIGATIONS);
    stricter.add(
        new ObligationRule(
            "refund-sod",
            Operation.REFUND_CREATE,
            Optional.of(PolicyTestKit.usd(2_000)),
            List.of(
                new Obligation(
                    ObligationType.SEPARATION_OF_DUTIES, ApprovalTier.SEPARATION_OF_DUTIES))));
    assertThat(ChangeClassifier.classify(v1, variant(2, PilotBaseline.POLICIES, stricter)))
        .isEqualTo(ChangeClass.NARROWING);
  }

  @Test
  void rollbackAndEquivocationAreRefusedAndTheLedgerDecidesAfterARestart() {
    List<byte[]> files = new ArrayList<>();
    activeAtRevisionOne(files);
    // Activate revision 3 (narrowing).
    List<BundlePolicy> narrowed = new ArrayList<>(PilotBaseline.POLICIES);
    narrowed.add(FORBID_GOODWILL_ORDERS);
    PolicyBundle v3 = variant(3, narrowed, PilotBaseline.OBLIGATIONS);
    files.add(kit.authorSigned(v3).toBytes());
    PolicyActivation first = activation();
    first.refresh(files);
    assertThat(first.active(ACME, Environment.SANDBOX).orElseThrow().ref().revision()).isEqualTo(3);

    // After a "restart", the directory also offers the old revision 1 and a different revision 3.
    PolicyBundle otherV3 = variant(3, PilotBaseline.POLICIES, PilotBaseline.OBLIGATIONS);
    List<byte[]> offered = new ArrayList<>(files);
    offered.add(kit.reviewed(otherV3).toBytes());
    PolicyActivation restarted = activation();
    PolicyActivation.Report report = restarted.refresh(offered);
    assertThat(report.rejected()).contains(BundleRejection.ROLLBACK, BundleRejection.EQUIVOCATION);
    assertThat(restarted.active(ACME, Environment.SANDBOX).orElseThrow().verified().digest())
        .isEqualTo(v3.digest());

    // Only the old revision on disk: nothing is active (fail closed), it is never re-activated.
    PolicyActivation onlyOld = activation();
    onlyOld.refresh(List.of(kit.reviewed(PolicyTestKit.baseline(1)).toBytes()));
    assertThat(onlyOld.active(ACME, Environment.SANDBOX)).isEmpty();
  }

  @Test
  void invalidPoliciesNeverActivateAndTheCurrentBundleStays() {
    List<byte[]> files = new ArrayList<>();
    PolicyActivation activation = activeAtRevisionOne(files);
    List<BundlePolicy> broken = new ArrayList<>(PilotBaseline.POLICIES);
    broken.add(
        new BundlePolicy(
            "misdeclared", PolicyEffect.FORBID, "permit (principal, action, resource);"));
    files.add(kit.authorSigned(variant(2, broken, PilotBaseline.OBLIGATIONS)).toBytes());
    assertThat(activation.refresh(files).rejected()).contains(BundleRejection.INVALID_POLICIES);
    assertThat(activation.active(ACME, Environment.SANDBOX).orElseThrow().ref().revision())
        .isEqualTo(1);
    assertThat(ledger.activations).hasSize(1);
  }

  @Test
  @Tag("FS-01")
  void whenTheActiveBundleExpiresOrDisappearsNothingIsActive() {
    List<byte[]> files = new ArrayList<>();
    PolicyActivation activation = activeAtRevisionOne(files);
    clock.set(PolicyTestKit.baseline(1).expiresAt());
    PolicyActivation.Report report = activation.refresh(files);
    assertThat(report.rejected()).contains(BundleRejection.EXPIRED);
    assertThat(activation.active(ACME, Environment.SANDBOX)).isEmpty();
    assertThat(activation.refresh(List.of()).activated()).isEmpty();
    assertThat(activation.anyActive()).isFalse();
  }
}
