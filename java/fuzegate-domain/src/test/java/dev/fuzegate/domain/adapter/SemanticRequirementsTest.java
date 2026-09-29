package dev.fuzegate.domain.adapter;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.domain.adapter.AdapterSupport.Cancellation;
import dev.fuzegate.domain.adapter.AdapterSupport.ConditionalWrite;
import dev.fuzegate.domain.adapter.AdapterSupport.EffectLimit;
import dev.fuzegate.domain.adapter.AdapterSupport.Idempotency;
import dev.fuzegate.domain.adapter.AdapterSupport.Lookup;
import dev.fuzegate.domain.adapter.AdapterSupport.Receipts;
import java.time.Duration;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * An operation is denied when its adapter cannot provide an essential semantic: a provider that
 * cannot bind a resource version, enforce idempotency or be looked up after an uncertain outcome is
 * never approximated by an application re-read.
 */
class SemanticRequirementsTest {

  private static final Optional<Money> TEN = Optional.of(new Money(1_000, "USD"));

  private static AdapterSupport refund(
      ConditionalWrite conditional,
      Idempotency idempotency,
      Optional<Duration> retention,
      Receipts receipts,
      Lookup lookup,
      boolean rejectionMeansNoEffect,
      EffectLimit limit) {
    return new AdapterSupport(
        new AdapterId("payments"),
        Operation.REFUND_CREATE,
        conditional,
        idempotency,
        retention,
        receipts,
        lookup,
        Cancellation.NONE,
        limit,
        rejectionMeansNoEffect);
  }

  private static final EffectLimit HUNDRED =
      new EffectLimit(Optional.of(new Money(10_000, "USD")), 1);

  private static AdapterSupport complete() {
    return refund(
        ConditionalWrite.RESOURCE_VERSION,
        Idempotency.PROVIDER_KEY,
        Optional.of(Duration.ofDays(7)),
        Receipts.PROVIDER_REFERENCE,
        Lookup.BY_IDEMPOTENCY_KEY,
        true,
        HUNDRED);
  }

  @Test
  void aCompleteDeclarationSupportsRefundsWithoutCancellation() {
    assertThat(SemanticRequirements.missing(complete(), Operation.REFUND_CREATE, TEN)).isEmpty();
  }

  @Test
  void eachMissingEssentialSemanticDeniesTheRefund() {
    assertThat(
            SemanticRequirements.missing(
                refund(
                    ConditionalWrite.NONE,
                    Idempotency.PROVIDER_KEY,
                    Optional.of(Duration.ofDays(7)),
                    Receipts.PROVIDER_REFERENCE,
                    Lookup.BY_IDEMPOTENCY_KEY,
                    true,
                    HUNDRED),
                Operation.REFUND_CREATE,
                TEN))
        .containsExactly("CONDITIONAL_WRITE");
    assertThat(
            SemanticRequirements.missing(
                refund(
                    ConditionalWrite.RESOURCE_VERSION,
                    Idempotency.NONE,
                    Optional.empty(),
                    Receipts.PROVIDER_REFERENCE,
                    Lookup.BY_IDEMPOTENCY_KEY,
                    true,
                    HUNDRED),
                Operation.REFUND_CREATE,
                TEN))
        .containsExactly("IDEMPOTENCY");
    assertThat(
            SemanticRequirements.missing(
                refund(
                    ConditionalWrite.RESOURCE_VERSION,
                    Idempotency.PROVIDER_KEY,
                    Optional.of(Duration.ofMinutes(30)),
                    Receipts.PROVIDER_REFERENCE,
                    Lookup.BY_IDEMPOTENCY_KEY,
                    true,
                    HUNDRED),
                Operation.REFUND_CREATE,
                TEN))
        .containsExactly("IDEMPOTENCY");
    assertThat(
            SemanticRequirements.missing(
                refund(
                    ConditionalWrite.RESOURCE_VERSION,
                    Idempotency.PROVIDER_KEY,
                    Optional.of(Duration.ofDays(7)),
                    Receipts.NONE,
                    Lookup.NONE,
                    false,
                    HUNDRED),
                Operation.REFUND_CREATE,
                TEN))
        .containsExactly("RECEIPTS", "LOOKUP", "REJECTION_MEANS_NO_EFFECT");
  }

  @Test
  void theDeclaredMaximumEffectMustCoverTheRequestInItsCurrency() {
    assertThat(
            SemanticRequirements.missing(
                complete(), Operation.REFUND_CREATE, Optional.of(new Money(10_001, "USD"))))
        .containsExactly("MAX_EFFECT");
    assertThat(
            SemanticRequirements.missing(
                complete(), Operation.REFUND_CREATE, Optional.of(new Money(100, "EUR"))))
        .containsExactly("MAX_EFFECT");
    assertThat(SemanticRequirements.missing(complete(), Operation.REFUND_CREATE, Optional.empty()))
        .containsExactly("MAX_EFFECT");
  }

  @Test
  void aDeclarationForAnotherOperationSupportsNothingElse() {
    assertThat(SemanticRequirements.missing(complete(), Operation.CUSTOMER_REPLY, Optional.empty()))
        .containsExactly("OPERATION");
    AdapterSupport read =
        new AdapterSupport(
            new AdapterId("support-desk"),
            Operation.SUPPORT_READ,
            ConditionalWrite.NONE,
            Idempotency.NONE,
            Optional.empty(),
            Receipts.NONE,
            Lookup.NONE,
            Cancellation.NONE,
            new EffectLimit(Optional.empty(), 1),
            true);
    assertThat(SemanticRequirements.missing(read, Operation.SUPPORT_READ, Optional.empty()))
        .isEmpty();
    assertThat(SemanticRequirements.missing(read, Operation.REFUND_CREATE, TEN))
        .containsExactly("OPERATION");
  }
}
