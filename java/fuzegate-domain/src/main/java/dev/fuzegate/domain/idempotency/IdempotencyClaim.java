package dev.fuzegate.domain.idempotency;

/** Result of claiming a caller idempotency key. */
public sealed interface IdempotencyClaim {

  /**
   * First use of the key in its scope: a new action and downstream key were persisted.
   *
   * @param record the new record
   */
  record Created(IdempotencyRecord record) implements IdempotencyClaim {}

  /**
   * Same key, same canonical request: the existing operation (same action, same downstream key).
   *
   * @param record the existing record
   */
  record Existing(IdempotencyRecord record) implements IdempotencyClaim {}

  /** Same key, materially different request: refused. The existing record is not disclosed. */
  record Conflict() implements IdempotencyClaim {}
}
