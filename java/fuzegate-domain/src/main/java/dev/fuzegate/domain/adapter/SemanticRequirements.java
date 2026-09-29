package dev.fuzegate.domain.adapter;

import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.domain.adapter.AdapterSupport.ConditionalWrite;
import dev.fuzegate.domain.adapter.AdapterSupport.Idempotency;
import dev.fuzegate.domain.adapter.AdapterSupport.Lookup;
import dev.fuzegate.domain.adapter.AdapterSupport.Receipts;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * The semantics each operation requires from its adapter (ADR-0010). A declaration that lacks one
 * of them denies the operation; there is no degraded mode.
 *
 * <ul>
 *   <li>{@code refund.create}: provider-enforced resource-version precondition, provider-enforced
 *       idempotency with at least {@link #MIN_KEY_RETENTION} key retention, a receipt, lookup by
 *       idempotency key, 4xx-means-no-effect, and a declared maximum amount that covers the
 *       request. Cancellation is not required: the pilot's supported semantic is "irreversible; an
 *       uncertain outcome is reconciled by lookup", never "retry and hope".
 *   <li>{@code customer.reply}: provider idempotency, receipt and lookup (enabled in Phase 12).
 *   <li>{@code support.read}: a bounded maximum; reads have no effect to make conditional.
 * </ul>
 */
public final class SemanticRequirements {

  public static final Duration MIN_KEY_RETENTION = Duration.ofHours(2);

  private SemanticRequirements() {}

  /**
   * Missing semantics, as stable names; empty when the declaration supports the operation.
   *
   * @param support the adapter's declaration
   * @param operation operation to run
   * @param amount trusted amount for money-moving operations
   */
  public static List<String> missing(
      AdapterSupport support, Operation operation, Optional<Money> amount) {
    List<String> missing = new ArrayList<>();
    if (support.operation() != operation) {
      missing.add("OPERATION");
      return missing;
    }
    switch (operation) {
      case REFUND_CREATE -> {
        if (support.conditionalWrite() != ConditionalWrite.RESOURCE_VERSION) {
          missing.add("CONDITIONAL_WRITE");
        }
        requireIdempotency(support, missing);
        if (!support.rejectionMeansNoEffect()) {
          missing.add("REJECTION_MEANS_NO_EFFECT");
        }
        if (amount.isEmpty()
            || support.maxEffect().maxAmount().isEmpty()
            || !amount.get().currency().equals(support.maxEffect().maxAmount().get().currency())
            || !amount.get().notGreaterThan(support.maxEffect().maxAmount().get())
            || support.maxEffect().maxRecords() != 1) {
          missing.add("MAX_EFFECT");
        }
      }
      case CUSTOMER_REPLY -> {
        requireIdempotency(support, missing);
        if (support.maxEffect().maxRecords() != 1) {
          missing.add("MAX_EFFECT");
        }
      }
      case SUPPORT_READ -> {
        if (support.maxEffect().maxRecords() < 1 || support.maxEffect().maxAmount().isPresent()) {
          missing.add("MAX_EFFECT");
        }
      }
      default -> missing.add("OPERATION");
    }
    return missing;
  }

  private static void requireIdempotency(AdapterSupport support, List<String> missing) {
    if (support.idempotency() != Idempotency.PROVIDER_KEY
        || support.keyRetention().map(r -> r.compareTo(MIN_KEY_RETENTION) < 0).orElse(true)) {
      missing.add("IDEMPOTENCY");
    }
    if (support.receipts() != Receipts.PROVIDER_REFERENCE) {
      missing.add("RECEIPTS");
    }
    if (support.lookup() != Lookup.BY_IDEMPOTENCY_KEY) {
      missing.add("LOOKUP");
    }
  }
}
