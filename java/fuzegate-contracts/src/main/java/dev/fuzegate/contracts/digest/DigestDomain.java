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
  RECORD("fuzegate:record:v1"),
  /** Signed policy bundle manifest contents (the bundle digest, Phase 4). */
  POLICY_BUNDLE("fuzegate:policy-bundle:v1"),
  /** Bytes covered by a policy bundle signature; distinct from the bundle digest. */
  POLICY_BUNDLE_SIGNATURE("fuzegate:policy-bundle-signature:v1"),
  /** Platform-owned Cedar schema text a bundle binds to. */
  CEDAR_SCHEMA("fuzegate:cedar-schema:v1"),
  /** Resolved target set of an action (targets, owner, recipient, versions, destination). */
  TARGET_SNAPSHOT("fuzegate:target-snapshot:v1"),
  /**
   * Pseudonymous identity of an effect recipient in the side-effect ledger (tenant and trusted
   * recipient reference), so recipients can be counted without storing the reference itself.
   */
  EFFECT_RECIPIENT("fuzegate:effect-recipient:v1"),
  /** Trusted exact-action approval preview shown to approvers (Phase 7). */
  APPROVAL_PREVIEW("fuzegate:approval-preview:v1"),
  /** Bytes covered by an approval grant signature; distinct from the grant payload digest. */
  APPROVAL_GRANT_SIGNATURE("fuzegate:approval-grant-signature:v1"),
  /** Typed confirmation of key fields submitted by an approver or reviewer. */
  APPROVAL_CONFIRMATION("fuzegate:approval-confirmation:v1"),
  /** Reviewed task template contents (Phase 7). */
  TASK_TEMPLATE("fuzegate:task-template:v1"),
  /** Trusted scope and impact preview of a task contract or contract change (Phase 7). */
  TASK_IMPACT("fuzegate:task-impact:v1"),
  /** Bounded, sanitized provider receipt returned by the executor (Phase 8). */
  PROVIDER_RECEIPT("fuzegate:provider-receipt:v1"),
  /** One append-only evidence record body, chained by sequence and previous hash (Phase 9). */
  EVIDENCE_RECORD("fuzegate:evidence-record:v1"),
  /** A salted sensitive payload kept outside the evidence chain (Phase 9). */
  EVIDENCE_PAYLOAD("fuzegate:evidence-payload:v1"),
  /** The internal dispatch order stored in the dispatch outbox (Phase 9). */
  DISPATCH_ORDER("fuzegate:dispatch-order:v1"),
  /**
   * The exact content a release would put on the wire, with its action and destination (Phase 12):
   * detector signals and release records bind to it, never to the text itself.
   */
  RELEASE_CONTENT("fuzegate:release-content:v1"),
  /** Complete reply resolution and current run label. */
  REPLY_BINDING("fuzegate:reply-binding:v1"),
  /** Reference value together with its authoritative source and version. */
  REPLY_REFERENCE("fuzegate:reply-reference:v1"),
  /** Approval envelopes carrying the complete reply binding (v1 remains for other actions). */
  REPLY_APPROVAL_ENVELOPE("fuzegate:approval-envelope:v2"),
  /** Execution envelopes carrying the complete reply binding. */
  REPLY_EXECUTION_ENVELOPE("fuzegate:execution-envelope:v2"),
  /** The ordered record hashes of one checkpointed range of an evidence stream (Phase 14). */
  EVIDENCE_BATCH("fuzegate:evidence-batch:v1"),
  /** A checkpoint body, identifying it in the checkpoint chain and to the witness (Phase 14). */
  EVIDENCE_CHECKPOINT("fuzegate:evidence-checkpoint:v1"),
  /**
   * The signature domain of a checkpoint (the batch root), reserved in the evidence settings since
   * Phase 9 and first used by Phase 14.
   */
  EVIDENCE_BATCH_ROOT_SIGNATURE("fuzegate:evidence-batch-root:v1"),
  /** The non-sensitive scope disclosures a checkpoint covers (Phase 14). */
  EVIDENCE_DISCLOSURE("fuzegate:evidence-disclosure:v1"),
  /** The schema, configuration and policy basis a checkpoint binds (Phase 14). */
  EVIDENCE_BASIS("fuzegate:evidence-basis:v1"),
  /** A witness's cosignature of one checkpoint (Phase 14). */
  EVIDENCE_WITNESS_SIGNATURE("fuzegate:evidence-witness:v1"),
  /** A witness's signed statement of the latest checkpoint of every stream it saw (Phase 14). */
  EVIDENCE_WITNESS_STATE_SIGNATURE("fuzegate:witness-state:v1"),
  /** Associated data binding an encrypted evidence payload to its identity (Phase 14). */
  EVIDENCE_SEALED_PAYLOAD("fuzegate:evidence-sealed-payload:v1");

  private final String tag;

  DigestDomain(String tag) {
    this.tag = tag;
  }

  public String tag() {
    return tag;
  }
}
