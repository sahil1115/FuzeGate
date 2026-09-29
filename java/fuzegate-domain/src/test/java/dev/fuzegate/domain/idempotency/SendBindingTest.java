package dev.fuzegate.domain.idempotency;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * A send may use a downstream key only through the committed record of the action's own scope,
 * created for exactly this action and canonical request, inside the resend window by the store's
 * clock (ADR-0010).
 */
@Tag("AT-RECON-01")
@Tag("AT-RECON-03")
@Tag("INV-08")
class SendBindingTest {

  static final Instant CREATED = Instant.parse("2026-09-24T10:00:00Z");
  static final DownstreamKey KEY = DownstreamKey.generate(new SecureRandom());

  static RefundCreateArguments refund(String order, long minor) {
    return new RefundCreateArguments(
        new ResourceId(order), new Money(minor, "USD"), RefundReason.DAMAGED);
  }

  static Digest canonical(ResolvedAction action, RefundCreateArguments arguments) {
    return new ActionProposal(
            action.requestId(),
            action.idempotencyKey(),
            Optional.empty(),
            arguments,
            Optional.empty())
        .requestDigest();
  }

  static ResolvedAction withDigest(ResolvedAction a, Digest digest) {
    return new ResolvedAction(
        a.actionId(),
        a.requestId(),
        a.idempotencyKey(),
        digest,
        a.identity(),
        a.task(),
        a.adapter(),
        a.arguments(),
        a.targets(),
        a.destination(),
        a.capabilities(),
        a.dataClasses(),
        a.effect(),
        a.resolvedAt());
  }

  /** A trusted refund action whose request digest is the canonical digest of its own request. */
  static ResolvedAction action() {
    ResolvedAction sample = SampleContracts.resolvedRefund("order-A-1", 1_000);
    return withDigest(sample, canonical(sample, refund("order-A-1", 1_000)));
  }

  static IdempotencyRecord record(IdempotencyScope scope, Digest digest, ActionId action) {
    return new IdempotencyRecord(
        scope,
        digest,
        action,
        KEY,
        CREATED,
        CREATED.plus(Duration.ofDays(6)),
        CREATED.plus(Duration.ofDays(8)));
  }

  static Optional<IdempotencyRecords.Committed> committed(IdempotencyRecord record, Instant at) {
    return Optional.of(new IdempotencyRecords.Committed(record, at));
  }

  static IdempotencyScope scope(
      String tenant, String principal, String workload, Operation operation, String key) {
    return new IdempotencyScope(
        new TenantId(tenant),
        new PrincipalId(principal),
        new WorkloadId(workload),
        operation,
        new IdempotencyKey(key));
  }

  @Test
  void theActionsOwnCommittedRecordInsideTheWindowAuthorizesTheSend() {
    ResolvedAction action = action();
    IdempotencyRecord own =
        record(SendBinding.scopeOf(action), action.requestDigest(), action.actionId());
    assertThat(SendBinding.check(action, committed(own, CREATED.plusSeconds(60)))).isEmpty();
    assertThat(SendBinding.scopeOf(action))
        .isEqualTo(
            scope(
                "tenant-acme",
                "user-support-lead-01",
                "wl-support-agent",
                Operation.REFUND_CREATE,
                "idem-refund-0001"));
    // A proposal that named the assigned task as its lookup hint is canonical too.
    ResolvedAction hinted =
        withDigest(
            action,
            new ActionProposal(
                    action.requestId(),
                    action.idempotencyKey(),
                    Optional.of(action.task().taskId()),
                    action.arguments(),
                    Optional.empty())
                .requestDigest());
    IdempotencyRecord hintedRecord =
        record(SendBinding.scopeOf(hinted), hinted.requestDigest(), hinted.actionId());
    assertThat(SendBinding.check(hinted, committed(hintedRecord, CREATED))).isEmpty();
  }

  @Test
  void noCommittedRecordNoSend() {
    assertThat(SendBinding.check(action(), Optional.empty()))
        .contains(SendRejection.RECORD_MISSING);
  }

  @Test
  void aRecordOfAnotherOperationOrScopeCannotBeUsed() {
    ResolvedAction action = action();
    for (IdempotencyScope other :
        new IdempotencyScope[] {
          scope(
              "tenant-acme",
              "user-support-lead-01",
              "wl-support-agent",
              Operation.CUSTOMER_REPLY,
              "idem-refund-0001"),
          scope(
              "tenant-globex",
              "user-support-lead-01",
              "wl-support-agent",
              Operation.REFUND_CREATE,
              "idem-refund-0001"),
          scope(
              "tenant-acme",
              "user-other",
              "wl-support-agent",
              Operation.REFUND_CREATE,
              "idem-refund-0001"),
          scope(
              "tenant-acme",
              "user-support-lead-01",
              "wl-other",
              Operation.REFUND_CREATE,
              "idem-refund-0001"),
          scope(
              "tenant-acme",
              "user-support-lead-01",
              "wl-support-agent",
              Operation.REFUND_CREATE,
              "idem-other")
        }) {
      assertThat(
              SendBinding.check(
                  action,
                  committed(record(other, action.requestDigest(), action.actionId()), CREATED)))
          .as(other.toString())
          .contains(SendRejection.RECORD_SCOPE_MISMATCH);
    }
  }

  @Test
  void aRecordOfAnotherActionCannotBeUsed() {
    ResolvedAction action = action();
    IdempotencyRecord foreign =
        record(SendBinding.scopeOf(action), action.requestDigest(), new ActionId("act-other"));
    assertThat(SendBinding.check(action, committed(foreign, CREATED)))
        .contains(SendRejection.RECORD_FOR_ANOTHER_ACTION);
  }

  @Test
  void aRecordOfAnotherCanonicalRequestOrderOrAmountCannotBeUsed() {
    ResolvedAction action = action();
    for (RefundCreateArguments other :
        new RefundCreateArguments[] {
          refund("order-A-1", 2_000),
          refund("order-A-2", 1_000),
          new RefundCreateArguments(
              new ResourceId("order-A-1"), new Money(1_000, "USD"), RefundReason.GOODWILL)
        }) {
      IdempotencyRecord recordForOther =
          record(SendBinding.scopeOf(action), canonical(action, other), action.actionId());
      assertThat(SendBinding.check(action, committed(recordForOther, CREATED)))
          .as(other.toString())
          .contains(SendRejection.REQUEST_DIGEST_MISMATCH);
    }
  }

  @Test
  void anActionWhoseDigestIsNotItsOwnCanonicalRequestIsRefused() {
    // The record was made for order-A-2; an action for order-A-1 that copies that digest (so the
    // record appears to match) is refused before the record is even considered.
    ResolvedAction base = action();
    Digest otherOrder = canonical(base, refund("order-A-2", 1_000));
    ResolvedAction forged = withDigest(base, otherOrder);
    IdempotencyRecord matching = record(SendBinding.scopeOf(forged), otherOrder, forged.actionId());
    assertThat(SendBinding.check(forged, committed(matching, CREATED)))
        .contains(SendRejection.NOT_CANONICAL_REQUEST);
    assertThat(SendBinding.check(SampleContracts.resolvedRefund(), Optional.empty()))
        .contains(SendRejection.NOT_CANONICAL_REQUEST);
  }

  @Test
  void anExpiredResendWindowByTheStoresClockRefusesTheSend() {
    ResolvedAction action = action();
    IdempotencyRecord own =
        record(SendBinding.scopeOf(action), action.requestDigest(), action.actionId());
    assertThat(SendBinding.check(action, committed(own, own.resendDeadline().minusMillis(1))))
        .isEmpty();
    assertThat(SendBinding.check(action, committed(own, own.resendDeadline())))
        .contains(SendRejection.RESEND_WINDOW_CLOSED);
    assertThat(SendBinding.check(action, committed(own, own.expiresAt())))
        .contains(SendRejection.RESEND_WINDOW_CLOSED);
  }
}
