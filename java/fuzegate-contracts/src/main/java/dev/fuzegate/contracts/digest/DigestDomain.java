package dev.fuzegate.contracts.digest;

/**
 * Domain-separation tags. A digest is {@code SHA-256(tag || 0x0A || RFC8785(value))}, so equal
 * canonical bytes under different purposes can never produce the same digest. Tags are versioned; a
 * new version of a digest definition gets a new tag and never reuses an old one.
 */
public enum DigestDomain {
  /** Idempotency comparison of a caller proposal: action, task_ref and arguments only. */
  ACTION_REQUEST("fuzegate:action-request:v1"),
  /** The material, immutable identity of a resolved action (what would be executed). */
  ACTION("fuzegate:action:v1"),
  /** Exact-action approval binding: action digest plus mutable security state. */
  APPROVAL_ENVELOPE("fuzegate:approval-envelope:v1"),
  /** Approval grant payload (the bytes a Phase 7 signature will cover). */
  APPROVAL_GRANT("fuzegate:approval-grant:v1"),
  /** Execution binding checked by the executor immediately before dispatch. */
  EXECUTION_ENVELOPE("fuzegate:execution-envelope:v1"),
  /** Immutable Task Contract version contents. */
  TASK_CONTRACT("fuzegate:task-contract:v1"),
  /** Any other stored record (decisions, reservations, intents, receipts, effects, events). */
  RECORD("fuzegate:record:v1");

  private final String tag;

  DigestDomain(String tag) {
    this.tag = tag;
  }

  public String tag() {
    return tag;
  }
}
