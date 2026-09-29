package dev.fuzegate.domain.idempotency;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Checks;
import java.time.Instant;

/**
 * A persisted idempotency record: one action per scope, with the canonical request digest it was
 * created for and its stable downstream key.
 *
 * @param scope tenant + action identity + caller key
 * @param requestDigest canonical request digest ({@code fuzegate:action-request:v1})
 * @param action the one action for this scope
 * @param downstreamKey stable provider idempotency key
 * @param createdAt creation (database clock)
 * @param resendDeadline requests may be sent with the key only before this
 * @param expiresAt retention end
 */
public record IdempotencyRecord(
    IdempotencyScope scope,
    Digest requestDigest,
    ActionId action,
    DownstreamKey downstreamKey,
    Instant createdAt,
    Instant resendDeadline,
    Instant expiresAt) {

  public IdempotencyRecord {
    Checks.present(scope, "scope");
    Checks.present(requestDigest, "request_digest");
    Checks.present(action, "action_id");
    Checks.present(downstreamKey, "downstream_key");
    Checks.present(createdAt, "created_at");
    Checks.present(resendDeadline, "resend_deadline");
    Checks.present(expiresAt, "expires_at");
    Checks.rule(resendDeadline.isAfter(createdAt), "resend_deadline", "after creation");
    Checks.rule(!expiresAt.isBefore(resendDeadline), "expires_at", "not before resend deadline");
  }

  public boolean resendAllowed(Instant now) {
    return now.isBefore(resendDeadline);
  }
}
