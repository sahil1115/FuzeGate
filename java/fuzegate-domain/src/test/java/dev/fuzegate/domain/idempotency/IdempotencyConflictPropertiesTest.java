package dev.fuzegate.domain.idempotency;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TaskId;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.constraints.IntRange;
import net.jqwik.api.constraints.Size;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint B1: idempotency digest conflicts (ADR-0010, INV-08).
 *
 * <ul>
 *   <li>Two proposals under one key have the same canonical request digest exactly when their
 *       material content (operation, task hint, order, amount, currency, reason) is equal; the
 *       correlation id and rationale never matter. Same key + different digest is a conflict.
 *   <li>A send is bound to a committed record only when the record is for the action's own scope
 *       (tenant, principal, workload, operation, key), its own action and its own canonical
 *       request, and the store's clock is inside the resend window; any single difference refuses
 *       with the first failing check.
 * </ul>
 */
@Tag("AT-RECON-01")
@Tag("AT-RECON-03")
@Tag("INV-08")
class IdempotencyConflictPropertiesTest {

  private static final RefundReason OTHER_REASON =
      java.util.Arrays.stream(RefundReason.values())
          .filter(r -> r != RefundReason.DAMAGED)
          .findFirst()
          .orElseThrow();

  private static ActionProposal proposal(List<Integer> c) {
    return new ActionProposal(
        new RequestId(c.get(0) == 0 ? "req-1" : "req-2"),
        new IdempotencyKey("idem-1"),
        c.get(1) == 0 ? Optional.empty() : Optional.of(new TaskId("task-refund-cust-a-0001")),
        new RefundCreateArguments(
            new ResourceId(c.get(2) == 0 ? "order-A-1" : "order-A-2"),
            new Money(c.get(3) == 0 ? 2_500 : 2_501, c.get(4) == 0 ? "USD" : "EUR"),
            c.get(5) == 0 ? RefundReason.DAMAGED : OTHER_REASON),
        c.get(6) == 0 ? Optional.empty() : Optional.of("the customer asked nicely; approved"));
  }

  @Property(tries = 3000, seed = "20260925701")
  void requestDigestsAreEqualExactlyWhenTheMaterialRequestIsEqual(
      @ForAll @Size(value = 7) List<@IntRange(min = 0, max = 1) Integer> a,
      @ForAll @Size(value = 7) List<@IntRange(min = 0, max = 1) Integer> b) {
    boolean material = a.subList(1, 6).equals(b.subList(1, 6));
    assertThat(proposal(a).requestDigest().equals(proposal(b).requestDigest())).isEqualTo(material);
  }

  /** Which part of the committed record differs from the action's own. */
  @Property(tries = 3000, seed = "20260925702")
  void aSendIsBoundOnlyToTheActionsOwnRecordInsideTheWindow(
      @ForAll @IntRange(min = 0, max = 5) int scopeChange,
      @ForAll boolean otherAction,
      @ForAll boolean otherRequest,
      @ForAll @IntRange(min = -2, max = 2) int secondsFromDeadline,
      @ForAll boolean missing) {
    ResolvedAction action = SendBindingTest.action();
    IdempotencyScope own = SendBinding.scopeOf(action);
    IdempotencyScope scope =
        switch (scopeChange) {
          case 1 ->
              SendBindingTest.scope(
                  "tenant-globex",
                  own.principal().value(),
                  own.workload().value(),
                  own.operation(),
                  own.key().value());
          case 2 ->
              SendBindingTest.scope(
                  own.tenant().value(),
                  "user-other",
                  own.workload().value(),
                  own.operation(),
                  own.key().value());
          case 3 ->
              SendBindingTest.scope(
                  own.tenant().value(),
                  own.principal().value(),
                  "wl-other",
                  own.operation(),
                  own.key().value());
          case 4 ->
              SendBindingTest.scope(
                  own.tenant().value(),
                  own.principal().value(),
                  own.workload().value(),
                  Operation.SUPPORT_READ,
                  own.key().value());
          case 5 ->
              SendBindingTest.scope(
                  own.tenant().value(),
                  own.principal().value(),
                  own.workload().value(),
                  own.operation(),
                  "idem-other");
          default -> own;
        };
    Digest digest =
        otherRequest
            ? SendBindingTest.canonical(action, SendBindingTest.refund("order-A-1", 1_001))
            : action.requestDigest();
    IdempotencyRecord record =
        SendBindingTest.record(
            scope, digest, otherAction ? new ActionId("act-other") : action.actionId());
    Instant readAt = record.resendDeadline().plus(Duration.ofSeconds(secondsFromDeadline));
    Optional<SendRejection> expected;
    if (missing) {
      expected = Optional.of(SendRejection.RECORD_MISSING);
    } else if (scopeChange != 0) {
      expected = Optional.of(SendRejection.RECORD_SCOPE_MISMATCH);
    } else if (otherAction) {
      expected = Optional.of(SendRejection.RECORD_FOR_ANOTHER_ACTION);
    } else if (otherRequest) {
      expected = Optional.of(SendRejection.REQUEST_DIGEST_MISMATCH);
    } else if (secondsFromDeadline >= 0) {
      expected = Optional.of(SendRejection.RESEND_WINDOW_CLOSED);
    } else {
      expected = Optional.empty();
    }
    assertThat(
            SendBinding.check(
                action, missing ? Optional.empty() : SendBindingTest.committed(record, readAt)))
        .isEqualTo(expected);
  }
}
