package dev.fuzegate.domain.idempotency;

import dev.fuzegate.contracts.model.Checks;
import java.time.Instant;
import java.util.Optional;

/**
 * Read access to committed idempotency records, used by the send path of a trusted adapter
 * (ADR-0010). The send path never accepts a record, a downstream key or a clock from its caller: it
 * reads the committed record for the action's own scope and judges the resend window by the store's
 * clock.
 */
@FunctionalInterface
public interface IdempotencyRecords {

  /**
   * The committed record of the scope, if any, with the store's clock at read time. Only committed
   * data is visible (a separate autocommit read). Throws when the store cannot be read; callers
   * fail closed.
   */
  Optional<Committed> committed(IdempotencyScope scope);

  /**
   * A committed record as read from the store.
   *
   * @param record the record
   * @param readAt the store's clock when it was read
   */
  record Committed(IdempotencyRecord record, Instant readAt) {

    public Committed {
      Checks.present(record, "record");
      Checks.present(readAt, "read_at");
    }
  }
}
