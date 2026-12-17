import type { JsonObject } from '../api/http';
import { REFUND_PREVIEW, taskBudget } from '../test/fixtures';

/**
 * PUBLIC PREVIEW ONLY (`vite build --mode pages`). The console's real API calls are answered in
 * the browser from a small synthetic dataset: no FuzeGate service, identity provider, provider or
 * network call is involved, nothing is authorized, and every change lives in memory until the page
 * is reloaded. Production builds never include this module (`import.meta.env.MODE` is replaced at
 * build time, so the import in main.tsx is removed; AT-PAGES-01 checks the built bundle).
 */

export const PREVIEW_MARKER = 'FUZEGATE_SYNTHETIC_PREVIEW';

const TENANT = 'tenant-acme';
const ME = 'user-alice';
const TASK = 'task-refunds-cust-a-0001';
const REPLY_TASK = 'task-replies-cust-a-0002';
const MIN = 60_000;

const digest = (c: string) => `sha256:${c.repeat(64)}`;

function at(offsetMs: number): string {
  return new Date(Date.now() + offsetMs).toISOString();
}

// ------------------------------------------------------------------------------ synthetic data

const CEILINGS: JsonObject = {
  max_total_spend: { minor_units: 20000, currency: 'USD' },
  max_single_spend: { minor_units: 15000, currency: 'USD' },
  max_effects: 5,
  max_records: 20,
  max_recipients: 5,
  max_irreversible_effects: 5,
  max_retries_per_action: 2,
  max_duration_seconds: 172800,
};

interface Action {
  id: string;
  operation: 'refund.create' | 'customer.reply';
  state: string;
  task: string;
  updatedMinAgo: number;
  order?: string;
  minor?: number;
  approval?: string;
  reason?: string;
}

const actions: Action[] = [
  { id: 'act-3f2a91c4', operation: 'refund.create', state: 'SUCCEEDED', task: TASK, updatedMinAgo: 95, order: 'order-A-1001', minor: 1500 },
  { id: 'act-8b7c0d12', operation: 'refund.create', state: 'SUCCEEDED', task: TASK, updatedMinAgo: 70, order: 'order-A-1002', minor: 3000 },
  { id: 'act-c41e7a09', operation: 'refund.create', state: 'UNKNOWN', task: TASK, updatedMinAgo: 24, order: 'order-A-1003', minor: 4000 },
  { id: 'act-5d9e2b66', operation: 'refund.create', state: 'AWAITING_APPROVAL', task: TASK, updatedMinAgo: 3, order: 'order-A-1004', minor: 2500, approval: 'apr-71c2e0aa' },
  { id: 'act-e0a4f3b8', operation: 'refund.create', state: 'AWAITING_APPROVAL', task: TASK, updatedMinAgo: 12, order: 'order-A-1005', minor: 12000, approval: 'apr-2b8d94f1' },
  { id: 'act-7a1b5c3d', operation: 'customer.reply', state: 'AWAITING_APPROVAL', task: REPLY_TASK, updatedMinAgo: 6, approval: 'apr-9e4c1d27' },
  { id: 'act-0c6d8e21', operation: 'refund.create', state: 'DENIED', task: TASK, updatedMinAgo: 40, order: 'order-B-2001', minor: 1000, reason: 'TASK_SCOPE_VIOLATION' },
];

interface Approval {
  id: string;
  action: string;
  status: string;
  createdMinAgo: number;
  expiresInMs: number;
  required: number;
  votes: { approver_id: string; decision: string }[];
  preview: JsonObject;
}

function refundPreview(a: Action): JsonObject {
  const order = a.order ?? '';
  const amount = { minor_units: a.minor ?? 0, currency: 'USD' };
  const display = `${Math.trunc((a.minor ?? 0) / 100)}.${String((a.minor ?? 0) % 100).padStart(2, '0')} USD`;
  return {
    ...REFUND_PREVIEW,
    action_id: a.id,
    task: { ...(REFUND_PREVIEW['task'] as JsonObject), task_id: TASK },
    target: { kind: 'ORDER', order_id: order, customer_id: 'cust-A', payment_id: order.replace('order', 'pay'), admitted_by: 'EXACT' },
    resource_versions: [{ kind: 'ORDER', resource_id: order, version: 'v3' }],
    recipient: { kind: 'ORIGINAL_PAYMENT_INSTRUMENT', reference: order.replace('order', 'pay') },
    amount,
    max_effect: { max_amount: amount, max_records: 1, max_recipients: 1 },
    state_before: { refundable_remaining: { minor_units: 15000, currency: 'USD' } },
    state_after: { refundable_remaining: { minor_units: 15000 - (a.minor ?? 0), currency: 'USD' } },
    confirmation: { TARGET: order, AMOUNT: display },
  };
}

/** A customer reply preview with plain agent text (built here, not from the test fixtures). */
function replyPreview(): JsonObject {
  const preview: JsonObject = {
    ...REFUND_PREVIEW,
    action_id: 'act-7a1b5c3d',
    operation: 'customer.reply',
    task: { ...(REFUND_PREVIEW['task'] as JsonObject), task_id: REPLY_TASK },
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
      { slot: 'payment_method', type: 'REFERENCE', agent_authored: false, reference_id: 'pii_bcdefghijklmnopqrstuvwxyza', field: 'order.payment_instrument', data_class: 'PAYMENT', subject: 'cust-A', source: { kind: 'ORDER', resource_id: 'order-A-1003', version: 'v3' }, value_binding: digest('f'), declassification_id: 'dcl-0001' },
      { slot: 'note', type: 'FREE_TEXT', agent_authored: true, text: 'Thanks for your patience; your refund is on its way.' },
    ],
    max_bytes: 8192,
    // A reply moves no money: its ceiling is one record to one recipient.
    max_effect: { max_records: 1, max_recipients: 1 },
    approval: { ...(REFUND_PREVIEW['approval'] as JsonObject), approvals_required: 2, typed_confirmation: ['TARGET'] },
    confirmation: { TARGET: 'ticket-A-7' },
  };
  const refundOnly = new Set(['amount', 'refund_reason', 'state_before', 'state_after', 'resource_versions']);
  return Object.fromEntries(Object.entries(preview).filter(([k]) => !refundOnly.has(k)));
}

const approvals: Approval[] = [
  { id: 'apr-71c2e0aa', action: 'act-5d9e2b66', status: 'PENDING', createdMinAgo: 3, expiresInMs: 12 * MIN, required: 1, votes: [], preview: {} },
  { id: 'apr-2b8d94f1', action: 'act-e0a4f3b8', status: 'PENDING', createdMinAgo: 12.5, expiresInMs: 2.5 * MIN, required: 1, votes: [], preview: {} },
  {
    id: 'apr-9e4c1d27',
    action: 'act-7a1b5c3d',
    status: 'PENDING',
    createdMinAgo: 6,
    expiresInMs: 9 * MIN,
    required: 2,
    votes: [{ approver_id: 'user-bob', decision: 'APPROVE' }],
    preview: replyPreview(),
  },
];
for (const p of approvals) {
  const a = actions.find((x) => x.id === p.action);
  if (a !== undefined && a.operation === 'refund.create') p.preview = refundPreview(a);
}
const loadedAt = Date.now();

function approvalJson(p: Approval): JsonObject {
  return {
    approval_id: p.id,
    status: p.status,
    created_at: new Date(loadedAt - p.createdMinAgo * MIN).toISOString(),
    expires_at: new Date(loadedAt + p.expiresInMs).toISOString(),
    approvals_required: p.required,
    votes: p.votes,
    trusted_preview: p.preview,
    trusted_preview_digest: digest(p.id.slice(-1)),
    unverified_agent_rationale: {
      label: 'UNVERIFIED_AGENT_RATIONALE',
      text: 'Customer reports the item arrived damaged; photos attached to the ticket.',
    },
  };
}

/** Budget use from the actions' synthetic ledger: SUCCEEDED is used, UNKNOWN is held. */
function budget(task: string): JsonObject {
  const mine = actions.filter((a) => a.task === task && a.operation === 'refund.create');
  const sum = (states: string[]) => mine.filter((a) => states.includes(a.state)).reduce((n, a) => n + (a.minor ?? 0), 0);
  const count = (states: string[]) => mine.filter((a) => states.includes(a.state)).length;
  const held = count(['RESERVED', 'INTENT_COMMITTED', 'DISPATCHING', 'UNKNOWN']);
  return {
    ...taskBudget({
      ceilings: CEILINGS,
      money:
        mine.length === 0
          ? []
          : [
              {
                currency: 'USD',
                confirmed_minor: sum(['SUCCEEDED']),
                held_minor: sum(['RESERVED', 'INTENT_COMMITTED', 'DISPATCHING', 'UNKNOWN']),
                unknown_minor: sum(['UNKNOWN']),
              },
            ],
      effects: [count(['SUCCEEDED']), held, count(['UNKNOWN']), 0],
      irreversible: [count(['SUCCEEDED']), held],
    }),
    observed_at: at(0),
  };
}

function summary(task: string): JsonObject {
  const mine = actions.filter((a) => a.task === task);
  const unknown = mine.filter((a) => a.state === 'UNKNOWN').length;
  return {
    task_id: task,
    available: true,
    lifecycle_state: 'ACTIVE',
    lifecycle_generation: 2,
    contract_version: 1,
    accepts_new_effects: true,
    queued: mine.filter((a) => ['READY', 'RESERVED'].includes(a.state)).length,
    committed_unsent: 0,
    in_flight: 0,
    unknown,
    established: mine.filter((a) => a.state === 'SUCCEEDED').length,
    held_reservations: unknown,
    reconciliation_status: unknown > 0 ? 'OUTSTANDING' : 'SETTLED',
    budget: budget(task),
  };
}

function contract(task: string): JsonObject {
  const refunds = task === TASK;
  return {
    schema_version: 'fuzegate.task-contract.v1',
    task_id: task,
    contract_version: 1,
    tenant_id: TENANT,
    initiating_principal: 'user-support-lead-01',
    workloads: [{ workload_id: 'wl-support-agent' }],
    lineage: { root_task_id: task },
    environment: 'SANDBOX',
    objective: refunds
      ? 'Resolve damaged-item tickets for customer A by refunding the affected orders.'
      : 'Reply to customer A about the status of their refunds.',
    allowed_operations: refunds ? ['refund.create', 'support.read'] : ['customer.reply', 'support.read'],
    prohibited_operations: ['model.generate'],
    resources: ['order-A-1001', 'order-A-1002', 'order-A-1003', 'order-A-1004', 'order-A-1005'].map((id) => ({
      kind: 'ORDER',
      mode: 'EXACT',
      resource_id: id,
    })),
    destinations: {
      allowed_destination_classes: [refunds ? 'PAYMENT_PROVIDER' : 'CUSTOMER_CHANNEL'],
      data_class_rules: [],
    },
    ceilings: CEILINGS,
    approval_obligations: [{ operation: refunds ? 'refund.create' : 'customer.reply', tier: 'PRIVILEGED' }],
    validity: { not_before: at(-2 * 60 * MIN), expires_at: at(46 * 60 * MIN) },
    completion_conditions: [{ type: 'HUMAN_CONFIRMATION' }],
    provenance: { template_id: refunds ? 'tmpl-support-refund' : 'tmpl-support-reply', template_version: 3 },
  };
}

function actionSummary(a: Action): JsonObject {
  return {
    action_id: a.id,
    operation: a.operation,
    state: a.state,
    release_status: a.state === 'SUCCEEDED' ? 'RELEASED' : 'NOT_APPLICABLE',
    task_id: a.task,
    updated_at: new Date(loadedAt - a.updatedMinAgo * MIN).toISOString(),
  };
}

function timeline(a: Action): JsonObject[] {
  const path: Record<string, string[]> = {
    SUCCEEDED: ['VALIDATED', 'AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED', 'DISPATCHING', 'SUCCEEDED'],
    UNKNOWN: ['VALIDATED', 'AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED', 'DISPATCHING', 'UNKNOWN'],
    AWAITING_APPROVAL: ['VALIDATED', 'AWAITING_APPROVAL'],
    READY: ['VALIDATED', 'AWAITING_APPROVAL', 'READY'],
    DENIED: ['DENIED'],
  };
  const steps = path[a.state] ?? [a.state];
  let from = 'PROPOSED';
  return steps.map((to, i) => {
    const row = {
      seq: i + 1,
      from_state: from,
      to_state: to,
      actor: ['DISPATCHING', 'SUCCEEDED', 'UNKNOWN'].includes(to) ? 'EXECUTOR' : to === 'READY' ? 'CONTROL' : 'BROKER',
      reason_code: a.reason !== undefined && to === 'DENIED' ? a.reason : `TO_${to}`,
      occurred_at: new Date(loadedAt - (a.updatedMinAgo + steps.length - i - 1) * MIN).toISOString(),
    };
    from = to;
    return row;
  });
}

function actionDoc(a: Action): JsonObject {
  const doc: JsonObject = {
    ...actionSummary(a),
    hard_denied: a.state === 'DENIED',
    override_available: false,
    created_at: new Date(loadedAt - (a.updatedMinAgo + 8) * MIN).toISOString(),
    timeline: timeline(a),
    task_binding: { task_id: a.task, contract_version: 1, lifecycle_generation: 2, contract_digest: digest('c') },
    task: summary(a.task),
    approvals: approvals
      .filter((p) => p.action === a.id)
      .map((p) => ({ approval_id: p.id, status: p.status, tier: 'PRIVILEGED' })),
    attempts: [],
    evidence: { note: 'Digest references only; the evidence journal holds the records.', references: [{ kind: 'REQUEST', digest: digest('1') }] },
  };
  if (['SUCCEEDED', 'UNKNOWN'].includes(a.state) && a.minor !== undefined) {
    doc['reservation'] = {
      reservation_id: `rsv-${a.id.slice(4)}`,
      state: a.state === 'UNKNOWN' ? 'HELD_UNKNOWN' : 'SETTLED',
      expires_at: at(30 * MIN),
      body: { amount: { minor_units: a.minor, currency: 'USD' } },
    };
    doc['effect'] = {
      effect_class: 'MONEY_MOVEMENT',
      status: a.state === 'UNKNOWN' ? 'UNKNOWN' : 'CONFIRMED',
      records: 1,
      irreversible: true,
      recorded_at: new Date(loadedAt - a.updatedMinAgo * MIN).toISOString(),
      amount: { minor_units: a.minor, currency: 'USD' },
      destination_id: 'dest-synthetic-payments',
    };
  }
  return doc;
}

const SESSION: JsonObject = {
  tenant_id: TENANT,
  principal_id: ME,
  mfa_assurance: 'DEVELOPMENT_SIMULATED',
  auth_time: at(-5 * MIN),
  expires_at: at(25 * MIN),
  csrf_token: 'preview-csrf',
  roles: [
    { role: 'ACTION_APPROVER', operation: 'refund.create' },
    { role: 'ACTION_APPROVER', operation: 'customer.reply' },
  ],
};

const COVERAGE: JsonObject = {
  source: 'docs/coverage-matrix.md',
  surfaces: [
    ['support.read', 'IMPLEMENTED_LOCAL', 'Task-scoped read through the executor.'],
    ['refund.create', 'IMPLEMENTED_LOCAL_DISPATCH_DISABLED', 'Exact-action approval, budgets, durable intent and fence; public sensitive dispatch disabled.'],
    ['customer.reply', 'IMPLEMENTED_LOCAL_DISPATCH_DISABLED', 'Synthetic narrow sink with release checks; public sensitive dispatch disabled.'],
    ['model.generate', 'UNSUPPORTED', 'Unregistered; live path disabled.'],
    ['shell', 'UNSUPPORTED', 'Denied.'],
    ['arbitrary_code', 'UNSUPPORTED', 'Denied.'],
    ['files', 'UNSUPPORTED', 'Denied.'],
    ['browser', 'UNSUPPORTED', 'Denied.'],
    ['generic_network_egress', 'UNSUPPORTED', 'Denied.'],
    ['mcp_tools', 'UNSUPPORTED', 'Denied.'],
    ['delegation_child_runs', 'UNSUPPORTED', 'Denied.'],
  ].map(([surface, status, basis]) => ({ surface: surface ?? '', status: status ?? '', basis: basis ?? '' })),
};

// ------------------------------------------------------------------------------ routing

function json(status: number, body: JsonObject): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const notFound = () => json(404, { error: 'NOT_FOUND' });

function decide(id: string, body: JsonObject): Response {
  const p = approvals.find((x) => x.id === id);
  if (p === undefined) return notFound();
  if (p.status !== 'PENDING') return json(409, { error: 'APPROVAL_NOT_PENDING' });
  const expected = p.preview['confirmation'] as JsonObject;
  const typed = (body['confirmation'] ?? {}) as JsonObject;
  if (body['decision'] === 'APPROVE' && Object.keys(expected).some((k) => typed[k] !== expected[k])) {
    return json(422, { error: 'CONFIRMATION_MISMATCH' });
  }
  const decision = body['decision'] === 'APPROVE' ? 'APPROVE' : 'DENY';
  p.votes = [...p.votes, { approver_id: ME, decision }];
  const approvals_ = p.votes.filter((v) => v.decision === 'APPROVE').length;
  const action = actions.find((a) => a.id === p.action);
  if (decision === 'DENY') {
    p.status = 'DENIED';
    if (action !== undefined) action.state = 'CANCELLED';
  } else if (approvals_ >= p.required) {
    p.status = 'APPROVED';
    if (action !== undefined) action.state = 'READY';
  }
  if (action !== undefined) action.updatedMinAgo = (loadedAt - Date.now()) / MIN;
  return json(200, { status: p.status, approvals: approvals_, approvals_required: p.required });
}

function route(method: string, url: URL, body: JsonObject): Response {
  const path = url.pathname;
  if (path.startsWith('/v1/admin')) return json(503, { error: 'PREVIEW_NO_SUPERVISOR' });
  if (path === '/console/v1/session') return json(200, SESSION);
  if (path === '/console/v1/session/logout') return json(200, {});
  if (method === 'POST') {
    const m = /^\/console\/v1\/approvals\/([^/]+)\/decision$/.exec(path);
    if (m?.[1] !== undefined) return decide(m[1], body);
    return json(403, { error: 'PREVIEW_READ_ONLY' });
  }
  if (path === '/console/v1/approvals') return json(200, { approvals: approvals.filter((p) => p.status === 'PENDING').map(approvalJson) });
  let m = /^\/console\/v1\/approvals\/([^/]+)$/.exec(path);
  if (m?.[1] !== undefined) {
    const p = approvals.find((x) => x.id === m?.[1]);
    if (p === undefined) return notFound();
    const a = actions.find((x) => x.id === p.action);
    const doc: JsonObject = {
      approval: approvalJson(p),
      action_id: p.action,
      freshness: { task_current: true, expired: false, reapproval_required: false },
      task: summary(a?.task ?? TASK),
      caller_hints: {
        advisory_only: true,
        holds_approver_role: true,
        mfa_present: true,
        mfa_assurance: 'DEVELOPMENT_SIMULATED',
        already_voted: p.votes.some((v) => v.approver_id === ME),
        is_initiator: false,
      },
    };
    doc['prior_refund_notice'] =
      a?.operation === 'refund.create'
        ? { schema_version: 'fuzegate.console-prior-refund-notice.v1', status: 'AVAILABLE', observed_at: at(0), truncated: false, items: [] }
        : { schema_version: 'fuzegate.console-prior-refund-notice.v1', status: 'NOT_APPLICABLE' };
    return json(200, doc);
  }
  if (path === '/console/v1/actions') {
    const state = url.searchParams.get('state');
    const list = actions
      .filter((a) => state === null || a.state === state)
      .sort((x, y) => x.updatedMinAgo - y.updatedMinAgo)
      .map(actionSummary);
    return json(200, { actions: list });
  }
  m = /^\/console\/v1\/actions\/([^/]+)$/.exec(path);
  if (m?.[1] !== undefined) {
    const a = actions.find((x) => x.id === m?.[1]);
    return a === undefined ? notFound() : json(200, actionDoc(a));
  }
  if (path === '/console/v1/tasks') {
    return json(200, {
      tasks: [TASK, REPLY_TASK].map((t) => {
        const s = summary(t);
        return {
          task_id: t,
          lifecycle_state: 'ACTIVE',
          contract_version: 1,
          environment: 'SANDBOX',
          updated_at: at(-3 * MIN),
          unknown_effects: s['unknown'] ?? 0,
          in_flight: 0,
          held_reservations: s['held_reservations'] ?? 0,
          reconciliation_status: s['reconciliation_status'] ?? 'SETTLED',
        };
      }),
      drafts: [],
    });
  }
  m = /^\/console\/v1\/tasks\/([^/]+)$/.exec(path);
  if (m?.[1] !== undefined) {
    const t = m[1];
    if (t !== TASK && t !== REPLY_TASK) return notFound();
    return json(200, {
      summary: summary(t),
      root_task_id: t,
      contract: contract(t),
      objective_label: 'DESCRIPTIVE_ONLY_NOT_AUTHORIZATION',
      versions: [{ contract_version: 1, contract_digest: digest('c'), created_at: at(-2 * 60 * MIN) }],
      lifecycle_events: [
        { to_state: 'DRAFT', to_generation: 1, actor_type: 'AUTHORIZED_HUMAN', reason_code: 'CREATED', occurred_at: at(-2 * 60 * MIN) },
        { to_state: 'ACTIVE', to_generation: 2, actor_type: 'AUTHORIZED_HUMAN', reason_code: 'ACTIVATION_REVIEWED', occurred_at: at(-110 * MIN) },
      ],
      change_requests: [],
      actions: actions.filter((a) => a.task === t).map(actionSummary),
    });
  }
  if (path === '/console/v1/coverage') return json(200, COVERAGE);
  if (path === '/console/v1/tenant-containment') {
    return json(200, {
      schema_version: 'fuzegate.console-tenant-containment.v1',
      tenant_id: TENANT,
      observed_at: at(0),
      kill_state: 'LIVE',
      lease_current_at_generation: true,
      restore_fence_blocks_actions: false,
      containment_permits_actions: true,
      scope: 'TENANT_CONTAINMENT_ONLY',
    });
  }
  if (path === '/console/v1/task-templates') return json(200, { templates: [] });
  return notFound();
}

/** Answers the console's API calls in the browser and labels the page as a synthetic preview. */
export function installPreview(): void {
  const real = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw, window.location.origin);
    if (!url.pathname.startsWith('/console/v1') && !url.pathname.startsWith('/v1/admin')) return real(input, init);
    let body: JsonObject = {};
    if (typeof init?.body === 'string' && init.body !== '') {
      try {
        body = JSON.parse(init.body) as JsonObject;
      } catch {
        return json(400, { error: 'MALFORMED_REQUEST' });
      }
    }
    // A short delay so loading states read as they would against a real service.
    await new Promise((r) => setTimeout(r, 120));
    return route(init?.method ?? 'GET', url, body);
  };
  const banner = document.createElement('div');
  banner.className = 'preview-banner';
  banner.setAttribute('role', 'note');
  banner.setAttribute('aria-label', 'Synthetic preview');
  banner.dataset['marker'] = PREVIEW_MARKER;
  banner.textContent =
    'Preview with synthetic data. Not connected to FuzeGate: nothing here authorizes, sends or stores anything, and changes reset on reload.';
  document.body.prepend(banner);
}
