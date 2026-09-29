package dev.fuzegate.domain.adapter;

import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.domain.adapter.AdapterSupport.Cancellation;
import dev.fuzegate.domain.adapter.AdapterSupport.ConditionalWrite;
import dev.fuzegate.domain.adapter.AdapterSupport.EffectLimit;
import dev.fuzegate.domain.adapter.AdapterSupport.Idempotency;
import dev.fuzegate.domain.adapter.AdapterSupport.Lookup;
import dev.fuzegate.domain.adapter.AdapterSupport.Receipts;
import dev.fuzegate.domain.budget.CostDeclaration;
import dev.fuzegate.domain.budget.CostDeclaration.CostBasis;
import java.time.Duration;
import java.util.Optional;

/**
 * The reviewed declarations of the synthetic payments adapter (ADR-0010, ADR-0011), shared by the
 * adapter and by the broker, which reserves budgets for it without ever loading the adapter itself
 * (Phase 10: the broker's classpath holds no adapter or transport).
 */
public final class PaymentsDeclarations {

  public static final AdapterId ADAPTER = new AdapterId("payments");

  /**
   * What the synthetic payments provider guarantees (reviewed with the adapter). It keeps keys
   * indefinitely; seven days is the declared, conservative lower bound. FuzeGate does not cancel
   * refunds: the supported semantic is "irreversible; reconcile by lookup". An asynchronous job's
   * own cancellability is recorded with the job (Phase 10), not used.
   */
  public static final AdapterSupport SUPPORT =
      new AdapterSupport(
          ADAPTER,
          Operation.REFUND_CREATE,
          ConditionalWrite.RESOURCE_VERSION,
          Idempotency.PROVIDER_KEY,
          Optional.of(Duration.ofDays(7)),
          Receipts.PROVIDER_REFERENCE,
          Lookup.BY_IDEMPOTENCY_KEY,
          Cancellation.NONE,
          new EffectLimit(Optional.of(new Money(10_000, "USD")), 1),
          true);

  /**
   * How the synthetic payments provider charges (ADR-0011): a refund moves exactly the requested
   * amount (settled at once, or by an asynchronous job), and the receipt amount is verified, so the
   * reserved amount is the cost.
   */
  public static final CostDeclaration COST =
      new CostDeclaration(
          ADAPTER, Operation.REFUND_CREATE, CostBasis.EXACT_REQUESTED_AMOUNT, Duration.ZERO);

  private PaymentsDeclarations() {}
}
