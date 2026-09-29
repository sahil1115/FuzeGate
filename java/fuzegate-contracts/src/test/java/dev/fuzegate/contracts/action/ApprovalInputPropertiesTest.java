package dev.fuzegate.contracts.action;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.constraints.IntRange;
import net.jqwik.api.constraints.Size;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint B1: canonical approval inputs (INV-06, TINV-11). An exact-action approval binds the
 * digest of its envelope. Over random pairs of envelopes that differ in any combination of their
 * inputs (action, action digest, identity, task version, target versions, policy revision, risk
 * revision, kill generation, task generation, maximum effect, executor and tier), the digests are
 * equal exactly when every input is equal, and the order in which target versions are listed never
 * matters. So an approval can never be reused for a materially different action or state.
 */
@Tag("AT-APPR-02")
@Tag("AT-CANON-05")
@Tag("AT-TASK-23")
@Tag("INV-06")
@Tag("TINV-11")
class ApprovalInputPropertiesTest {

  private static final int FIELDS = 13;

  /** Builds an envelope where input {@code i} takes its {@code choice[i]}-th value (0 or 1). */
  private static ApprovalEnvelope envelope(List<Integer> choice, boolean reversedVersions) {
    ApprovalEnvelope base = SampleContracts.envelope();
    TaskBindingRef task = base.task();
    List<ResourceVersion> versions =
        new ArrayList<>(
            List.of(
                new ResourceVersion(
                    new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
                    choice.get(4) == 0 ? "etag-7" : "etag-8"),
                new ResourceVersion(
                    new ResourceRef(ResourceKind.PAYMENT, new ResourceId("pay-order-A-1")),
                    choice.get(5) == 0 ? "etag-3" : "etag-4")));
    if (reversedVersions) {
      Collections.reverse(versions);
    }
    MutableStateBinding state =
        new MutableStateBinding(
            versions,
            new PolicyRef(base.state().policy().bundleDigest(), choice.get(6) == 0 ? 12 : 13),
            choice.get(7) == 0 ? 4 : 5,
            choice.get(8) == 0 ? 0 : 1,
            choice.get(9) == 0 ? 2 : 3);
    return new ApprovalEnvelope(
        new ActionId(choice.get(0) == 0 ? "act-0001" : "act-0002"),
        choice.get(1) == 0 ? base.actionDigest() : new Digest("sha256:" + "ab".repeat(32)),
        choice.get(2) == 0
            ? base.identity()
            : new ActionIdentity(
                base.identity().tenant(),
                base.identity().initiatingPrincipal(),
                base.identity().workload(),
                new RunId("run-0002"),
                Optional.empty(),
                List.of()),
        choice.get(3) == 0
            ? task
            : new TaskBindingRef(task.taskId(), task.contractVersion() + 1, task.contractDigest()),
        state,
        new EffectCeiling(
            Optional.of(new Money(choice.get(10) == 0 ? 2_500 : 2_501, "USD")),
            choice.get(11) == 0 ? 1 : 2,
            0),
        new ExecutorId(choice.get(12) == 0 ? "executor-refunds-01" : "executor-refunds-02"),
        ApprovalTier.PRIVILEGED);
  }

  @Property(tries = 3000, seed = "20260925601")
  void envelopeDigestsAreEqualExactlyWhenEveryInputIsEqual(
      @ForAll @Size(value = FIELDS) List<@IntRange(min = 0, max = 1) Integer> a,
      @ForAll @Size(value = FIELDS) List<@IntRange(min = 0, max = 1) Integer> b,
      @ForAll boolean reverseA,
      @ForAll boolean reverseB,
      @ForAll boolean dualControl) {
    ApprovalEnvelope first = envelope(a, reverseA);
    ApprovalEnvelope second = envelope(b, reverseB);
    if (dualControl) {
      second =
          new ApprovalEnvelope(
              second.actionId(),
              second.actionDigest(),
              second.identity(),
              second.task(),
              second.state(),
              second.maxEffect(),
              second.executor(),
              ApprovalTier.DUAL_CONTROL);
    }
    boolean sameInputs = a.equals(b) && !dualControl;
    assertThat(first.digest().equals(second.digest())).isEqualTo(sameInputs);
    // Listing order is not an input: sets are canonicalized before hashing.
    assertThat(envelope(a, !reverseA).digest()).isEqualTo(first.digest());
    // Random pairs rarely differ in exactly one input, so flip each input on its own as well:
    // every single-input change must change the digest.
    for (int i = 0; i < FIELDS; i++) {
      List<Integer> flipped = new ArrayList<>(a);
      flipped.set(i, 1 - a.get(i));
      assertThat(envelope(flipped, reverseA).digest())
          .as("input %d", i)
          .isNotEqualTo(first.digest());
    }
  }
}
