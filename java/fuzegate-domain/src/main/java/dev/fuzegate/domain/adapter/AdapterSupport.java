package dev.fuzegate.domain.adapter;

import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import java.time.Duration;
import java.util.Optional;

/**
 * What one adapter's protected system actually guarantees for one operation (ADR-0010). The
 * declaration is written next to the adapter code and reviewed with it; it is never inferred at
 * runtime or taken from the provider's own claims. {@link SemanticRequirements} compares it with
 * what the operation needs and denies the operation if anything is missing: an application re-read
 * never substitutes for a provider-enforced precondition.
 *
 * @param adapter adapter id
 * @param operation operation
 * @param conditionalWrite whether the provider enforces a resource-version precondition itself
 * @param idempotency whether the provider enforces idempotency keys itself
 * @param keyRetention how long the provider remembers a key; present iff idempotency is enforced
 * @param receipts whether a successful effect returns a provider reference
 * @param lookup whether an effect can be looked up by its idempotency key (reconciliation)
 * @param cancellation whether an accepted effect can be cancelled
 * @param maxEffect largest effect one call can make
 * @param rejectionMeansNoEffect whether a 4xx answer guarantees that no effect happened
 */
public record AdapterSupport(
    AdapterId adapter,
    Operation operation,
    ConditionalWrite conditionalWrite,
    Idempotency idempotency,
    Optional<Duration> keyRetention,
    Receipts receipts,
    Lookup lookup,
    Cancellation cancellation,
    EffectLimit maxEffect,
    boolean rejectionMeansNoEffect) {

  /** Provider-enforced preconditions. */
  public enum ConditionalWrite {
    NONE,
    /** The provider refuses the write unless the bound resource version is still current. */
    RESOURCE_VERSION
  }

  /** Provider-enforced idempotency. */
  public enum Idempotency {
    NONE,
    /** Same key + same request returns the first result; same key + other request is refused. */
    PROVIDER_KEY
  }

  /** Receipts for effects. */
  public enum Receipts {
    NONE,
    PROVIDER_REFERENCE
  }

  /** Authoritative lookup of an effect after an uncertain outcome. */
  public enum Lookup {
    NONE,
    BY_IDEMPOTENCY_KEY
  }

  /** Cancellation of an accepted effect. */
  public enum Cancellation {
    NONE,
    BEFORE_SETTLEMENT
  }

  /**
   * Maximum effect of one call.
   *
   * @param maxAmount largest amount one call can move, for money-moving operations
   * @param maxRecords largest number of records one call can change or return
   */
  public record EffectLimit(Optional<Money> maxAmount, int maxRecords) {
    public EffectLimit {
      Checks.present(maxAmount, "max_amount");
      Checks.range(maxRecords, 0, 1_000, "max_records");
    }
  }

  public AdapterSupport {
    Checks.present(adapter, "adapter_id");
    Checks.present(operation, "operation");
    Checks.present(conditionalWrite, "conditional_write");
    Checks.present(idempotency, "idempotency");
    Checks.present(keyRetention, "key_retention");
    Checks.rule(
        (idempotency == Idempotency.PROVIDER_KEY) == keyRetention.isPresent(),
        "key_retention",
        "declared exactly when the provider enforces keys");
    Checks.present(receipts, "receipts");
    Checks.present(lookup, "lookup");
    Checks.present(cancellation, "cancellation");
    Checks.present(maxEffect, "max_effect");
  }
}
