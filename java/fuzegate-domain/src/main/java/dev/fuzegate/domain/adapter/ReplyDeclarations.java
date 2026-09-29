package dev.fuzegate.domain.adapter;

import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.domain.budget.CostDeclaration;
import dev.fuzegate.domain.budget.CostDeclaration.CostBasis;
import java.time.Duration;
import java.util.Optional;

/**
 * The reviewed declarations of the synthetic customer-reply sink (Phase 12), shared by the adapter
 * and the broker (which reserves budgets without loading the adapter). The sink delivers one
 * plain-text message per key to the ticket's customer through the customer's registered channel; it
 * keeps keys for seven days, answers lookups by key, refuses with no effect on any 4xx, and cannot
 * recall a delivered message.
 */
public final class ReplyDeclarations {

  public static final AdapterId ADAPTER = new AdapterId("customer-reply-sink");

  /** The one registered reply sink of the pilot (synthetic; no real e-mail is ever sent). */
  public static final DestinationId DESTINATION =
      new DestinationId("dest-synthetic-customer-channel");

  public static final AdapterSupport SUPPORT =
      new AdapterSupport(
          ADAPTER,
          Operation.CUSTOMER_REPLY,
          AdapterSupport.ConditionalWrite.RESOURCE_VERSION,
          AdapterSupport.Idempotency.PROVIDER_KEY,
          Optional.of(Duration.ofDays(7)),
          AdapterSupport.Receipts.PROVIDER_REFERENCE,
          AdapterSupport.Lookup.BY_IDEMPOTENCY_KEY,
          AdapterSupport.Cancellation.NONE,
          new AdapterSupport.EffectLimit(Optional.empty(), 1),
          true);

  /** A reply moves no money. */
  public static final CostDeclaration COST =
      new CostDeclaration(ADAPTER, Operation.CUSTOMER_REPLY, CostBasis.NO_COST, Duration.ZERO);

  private ReplyDeclarations() {}
}
