import type { JsonObject } from '../api/http';

/**
 * Synthetic server documents shaped like the control service's console gateway responses
 * (ConsoleReads, ApprovalView, RefundPreviews, ReplyPreviews). Hostile strings stand in for
 * agent-controlled text: markup, remote images, links, script and direction-changing characters.
 */

export const HOSTILE =
  '<img src="https://attacker.example/pixel.png"> <script>alert(1)</script> visit https://attacker.example/pay \u202Eevil\u202C';

const digest = (c: string) => `sha256:${c.repeat(64)}`;

const common = {
  schema_version: 'fuzegate.approval-preview.v1',
  tenant_id: 'tenant-acme',
  initiating_principal: 'user-support-lead-01',
  workload_id: 'wl-support-agent',
  run_id: 'run-0001',
  action_id: 'act-1',
  action_digest: digest('a'),
  adapter: 'adapter-synthetic',
  task: {
    task_id: 'task-refund-cust-a-0001',
    contract_version: 1,
    contract_digest: digest('c'),
    lifecycle_generation: 2,
    environment: 'SANDBOX',
  },
  resource_versions: [{ kind: 'ORDER', resource_id: 'order-A-1', version: 'v1' }],
  max_effect: { max_amount: { minor_units: 2500, currency: 'USD' }, max_records: 1, max_recipients: 1 },
  capabilities: ['SPEND_MONEY'],
  data_classes: ['PAYMENT'],
  destination: { destination_id: 'dest-synthetic-payments', destination_class: 'PAYMENT_PROVIDER', environment: 'SANDBOX' },
  policy: {
    bundle_digest: digest('b'),
    revision: 7,
    outcome: 'REQUIRE_APPROVAL',
    reason: 'REFUND_NEEDS_PRIVILEGED_APPROVAL',
    obligations: [{ type: 'EXACT_ACTION_APPROVAL', tier: 'PRIVILEGED' }],
    determining_policies: ['refund-privileged'],
  },
  risk: { level: 'NONE', revision: 0 },
  kill_generation: 1,
  executor_id: 'executor-refunds-01',
};

export const REFUND_PREVIEW: JsonObject = {
  ...common,
  operation: 'refund.create',
  target: { kind: 'ORDER', order_id: 'order-A-1', customer_id: 'cust-A', payment_id: 'pay-A-1', admitted_by: 'EXACT' },
  recipient: { kind: 'ORIGINAL_PAYMENT_INSTRUMENT', reference: 'pay-A-1' },
  amount: { minor_units: 2500, currency: 'USD' },
  refund_reason: 'DAMAGED',
  state_before: { refundable_remaining: { minor_units: 5000, currency: 'USD' } },
  state_after: { refundable_remaining: { minor_units: 2500, currency: 'USD' } },
  reversibility: 'IRREVERSIBLE',
  durable_side_effects: true,
  approval: {
    tier: 'PRIVILEGED',
    approvals_required: 1,
    initiator_must_approve: false,
    self_approval_allowed: false,
    mfa_required: true,
    typed_confirmation: ['TARGET', 'AMOUNT'],
  },
  confirmation: { TARGET: 'order-A-1', AMOUNT: '25.00 USD' },
};

export const REPLY_PREVIEW: JsonObject = {
  ...common,
  operation: 'customer.reply',
  capabilities: ['DATA_EGRESS'],
  data_classes: ['CUSTOMER_PII', 'UNTRUSTED_CONTENT'],
  destination: { destination_id: 'dest-synthetic-customer-channel', destination_class: 'CUSTOMER_CHANNEL', environment: 'SANDBOX' },
  target: { kind: 'TICKET', ticket_id: 'ticket-A-7', customer_id: 'cust-A' },
  recipient: { kind: 'TICKET_CUSTOMER_REGISTERED_CHANNEL', customer_id: 'cust-A', channel: 'EMAIL', count: 1 },
  template_id: 'refund_confirmation.v1',
  reply_binding: digest('d'),
  label_classes: ['CUSTOMER_PII', 'PAYMENT', 'UNTRUSTED_CONTENT'],
  label_subjects: ['cust-A'],
  slots: [
    { slot: 'customer_name', type: 'REFERENCE', agent_authored: false, reference_id: 'pii_abcdefghijklmnopqrstuvwxyz', field: 'customer.display_name', data_class: 'CUSTOMER_PII', subject: 'cust-A', source: { kind: 'CUSTOMER', resource_id: 'cust-A', version: 'c3' }, value_binding: digest('e') },
    { slot: 'payment_method', type: 'REFERENCE', agent_authored: false, reference_id: 'pii_bcdefghijklmnopqrstuvwxyza', field: 'order.payment_instrument', data_class: 'PAYMENT', subject: 'cust-A', source: { kind: 'ORDER', resource_id: 'order-A-1', version: 'v1' }, value_binding: digest('f'), declassification_id: 'dcl-0001' },
    { slot: 'note', type: 'FREE_TEXT', agent_authored: true, text: HOSTILE },
  ],
  max_bytes: 8192,
  reversibility: 'IRREVERSIBLE',
  durable_side_effects: true,
  approval: {
    tier: 'PRIVILEGED',
    approvals_required: 1,
    initiator_must_approve: false,
    self_approval_allowed: false,
    mfa_required: true,
    typed_confirmation: ['TARGET'],
  },
  confirmation: { TARGET: 'ticket-A-7' },
};

/** The console's advisory per-task budget observation (closed v1 shape). */
export function taskBudget(
  o: {
    ceilings?: JsonObject;
    money?: JsonObject[];
    effects?: [number, number, number, number];
    irreversible?: [number, number];
  } = {},
): JsonObject {
  const [confirmed, held, unknown, released] = o.effects ?? [1, 0, 0, 0];
  const [irrConfirmed, irrHeld] = o.irreversible ?? [1, 0];
  return {
    schema_version: 'fuzegate.console-task-budget.v1',
    basis: 'SIDE_EFFECT_LEDGER',
    advisory_only: true,
    contract_version: 1,
    ceilings: o.ceilings ?? {
      max_total_spend: { minor_units: 5000, currency: 'USD' },
      max_effects: 3,
      max_records: 10,
      max_recipients: 1,
      max_irreversible_effects: 2,
      max_retries_per_action: 2,
      max_duration_seconds: 86400,
    },
    observed_at: '2026-09-28T10:01:00.000Z',
    money: o.money ?? [{ currency: 'USD', confirmed_minor: 1000, held_minor: 0, unknown_minor: 0 }],
    effects: { confirmed, held, unknown, released },
    irreversible_effects: { confirmed: irrConfirmed, held: irrHeld },
  };
}

export function approvalDoc(
  preview: JsonObject,
  overrides: {
    status?: string;
    stale?: string;
    replacedBy?: string;
    mfa?: boolean;
    notice?: JsonObject;
    budget?: JsonObject | null;
  } = {},
): JsonObject {
  const stale = overrides.stale;
  const freshness: JsonObject = {
    task_current: stale === undefined,
    expired: false,
    reapproval_required: stale !== undefined,
  };
  if (stale !== undefined) freshness['stale_reason'] = stale;
  if (overrides.replacedBy !== undefined) freshness['replaced_by'] = overrides.replacedBy;
  const doc: JsonObject = {
    approval: {
      approval_id: 'apr-1',
      status: overrides.status ?? 'PENDING',
      created_at: '2026-09-28T10:00:00.000Z',
      expires_at: '2026-09-28T10:15:00.000Z',
      approvals_required: 1,
      votes: [],
      trusted_preview: preview,
      trusted_preview_digest: digest('9'),
      unverified_agent_rationale: { label: 'UNVERIFIED_AGENT_RATIONALE', text: HOSTILE },
    },
    action_id: 'act-1',
    freshness,
    task: {
      task_id: 'task-refund-cust-a-0001',
      available: true,
      lifecycle_state: stale === undefined ? 'ACTIVE' : 'PAUSED',
      lifecycle_generation: stale === undefined ? 2 : 3,
      contract_version: 1,
      accepts_new_effects: stale === undefined,
      queued: 1,
      committed_unsent: 0,
      in_flight: 0,
      unknown: 0,
      established: 0,
      held_reservations: 0,
      reconciliation_status: 'SETTLED',
      ...(overrides.budget === null ? {} : { budget: overrides.budget ?? taskBudget() }),
    },
    caller_hints: {
      advisory_only: true,
      holds_approver_role: true,
      mfa_present: overrides.mfa ?? true,
      mfa_assurance: overrides.mfa === false ? 'NONE' : 'DEVELOPMENT_SIMULATED',
      already_voted: false,
      is_initiator: false,
    },
  };
  if (overrides.notice !== undefined) doc['prior_refund_notice'] = overrides.notice;
  return doc;
}

/** LUW-P1: the console approval read's advisory notice (closed v1 shape; outside the digest). */
export const NOTICE_SCHEMA = 'fuzegate.console-prior-refund-notice.v1';

export const NOTICE_ITEM_UNKNOWN: JsonObject = {
  action_id: 'act-u2',
  action_state: 'UNKNOWN',
  reservation_state: 'HELD_UNKNOWN',
  effect_status: 'UNKNOWN',
  amount: { minor_units: 1000, currency: 'USD' },
  created_at: '2026-10-08T06:58:40.123Z',
  same_task: true,
  matched_on: ['ORDER', 'PAYMENT'],
};

export const NOTICE_ITEM_PENDING: JsonObject = {
  action_id: 'act-p3',
  action_state: 'AWAITING_APPROVAL',
  amount: { minor_units: 500, currency: 'USD' },
  created_at: '2026-10-08T06:57:00.000Z',
  same_task: false,
  matched_on: ['PAYMENT'],
};

export function noticeAvailable(items: JsonObject[], truncated = false): JsonObject {
  return {
    schema_version: NOTICE_SCHEMA,
    status: 'AVAILABLE',
    observed_at: '2026-10-08T07:00:00.000Z',
    truncated,
    items,
  };
}

export function noticeStatus(status: string): JsonObject {
  return { schema_version: NOTICE_SCHEMA, status };
}

export const PREVIEW_DIGEST = digest('9');

export const DENIED_ACTION: JsonObject = {
  action_id: 'act-9',
  operation: 'refund.create',
  state: 'DENIED',
  release_status: 'NOT_APPLICABLE',
  hard_denied: true,
  override_available: false,
  created_at: '2026-09-28T10:00:00.000Z',
  updated_at: '2026-09-28T10:01:00.000Z',
  timeline: [
    { seq: 1, from_state: 'PROPOSED', to_state: 'DENIED', actor: 'BROKER', reason_code: 'POLICY_DENY', occurred_at: '2026-09-28T10:01:00.000Z' },
  ],
  approvals: [],
  attempts: [],
  evidence: { note: 'Digest references only.', references: [{ kind: 'REQUEST', digest: digest('1') }] },
};

export const TASK_DOC: JsonObject = {
  summary: {
    task_id: 'task-wide',
    available: true,
    lifecycle_state: 'ACTIVE',
    lifecycle_generation: 2,
    contract_version: 1,
    accepts_new_effects: true,
    queued: 0,
    committed_unsent: 0,
    in_flight: 1,
    unknown: 2,
    established: 3,
    held_reservations: 2,
    reconciliation_status: 'OUTSTANDING',
    budget: taskBudget({
      ceilings: {
        max_total_spend: { minor_units: 5000, currency: 'USD' },
        max_effects: 3,
        max_records: 10,
        max_recipients: 0,
        max_irreversible_effects: 1,
        max_retries_per_action: 2,
        max_duration_seconds: 86400,
      },
      money: [{ currency: 'USD', confirmed_minor: 1500, held_minor: 3000, unknown_minor: 3000 }],
      effects: [1, 2, 2, 0],
      irreversible: [1, 0],
    }),
  },
  root_task_id: 'task-wide',
  contract: {
    schema_version: 'fuzegate.task-contract.v1',
    task_id: 'task-wide',
    contract_version: 1,
    tenant_id: 'tenant-acme',
    initiating_principal: 'user-support-lead-01',
    workloads: [{ workload_id: 'wl-support-agent' }],
    lineage: { root_task_id: 'task-wide' },
    environment: 'PRODUCTION',
    objective: 'Refund <b>everyone</b> https://attacker.example',
    allowed_operations: ['refund.create', 'support.read'],
    prohibited_operations: ['model.generate'],
    resources: [{ kind: 'ORDER', mode: 'SELECTOR', selector: { kind: 'ORDER', customer_id: 'cust-A' } }],
    destinations: { allowed_destination_classes: ['PAYMENT_PROVIDER'], data_class_rules: [] },
    ceilings: {
      max_total_spend: { minor_units: 5000, currency: 'USD' },
      max_effects: 3,
      max_records: 10,
      max_recipients: 0,
      max_irreversible_effects: 1,
      max_retries_per_action: 2,
      max_duration_seconds: 86400,
    },
    approval_obligations: [],
    validity: { not_before: '2026-09-23T00:00:00.000Z', expires_at: '2026-09-30T00:00:00.000Z' },
    completion_conditions: [{ type: 'HUMAN_CONFIRMATION' }],
    provenance: { template_id: 'tmpl-support-refund', template_version: 3 },
  },
  objective_label: 'DESCRIPTIVE_ONLY_NOT_AUTHORIZATION',
  versions: [{ contract_version: 1, contract_digest: digest('c'), created_at: '2026-09-23T00:00:00.000Z' }],
  lifecycle_events: [],
  change_requests: [],
  actions: [],
};

export const IMPACT_DOC: JsonObject = {
  impact: {
    schema_version: 'fuzegate.task-impact.v1',
    kind: 'CHANGE',
    tenant_id: 'tenant-acme',
    task_id: 'task-wide',
    lifecycle_generation: 2,
    initiating_principal: 'user-support-lead-01',
    provenance: {},
    objective: { label: 'DESCRIPTIVE_ONLY', text: 'Refund order A-1' },
    before: { environment: 'SANDBOX', allowed_operations: ['support.read'], ceilings: { max_effects: 1 } },
    after: { environment: 'SANDBOX', allowed_operations: ['refund.create', 'support.read'], ceilings: { max_effects: 1 } },
    change_class: 'EXPANSION',
    widened: ['allowed_operations'],
    narrowed: [],
    risk: 'HIGH',
    review: { reviews_required: 2, self_review_allowed: false, mfa_required: true, typed_confirmation: ['TARGET'], delay_seconds: 900 },
    confirmation: { TARGET: 'task-wide' },
  },
  impact_digest: digest('7'),
};

export const CSRF_TOKEN = 'csrf-test-token';

export const SESSION: JsonObject = {
  tenant_id: 'tenant-acme',
  principal_id: 'user-alice',
  mfa_assurance: 'DEVELOPMENT_SIMULATED',
  auth_time: '2026-09-28T10:00:00.000Z',
  expires_at: '2026-09-28T10:30:00.000Z',
  csrf_token: CSRF_TOKEN,
  roles: [{ role: 'ACTION_APPROVER', operation: 'refund.create' }],
};
