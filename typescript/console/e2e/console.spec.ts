import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import {
  approvalDoc,
  CSRF_TOKEN,
  DENIED_ACTION,
  PREVIEW_DIGEST,
  REFUND_PREVIEW,
  REPLY_PREVIEW,
  SESSION,
  TASK_DOC,
  taskBudget,
} from '../src/test/fixtures';
import type { JsonObject } from '../src/api/http';
import { str } from '../src/api/json';
import { ATTENTION_STATES } from '../src/actions/attention';
import { installBackend } from './backend';

const ORIGIN = 'http://127.0.0.1:4173';
const APPROVAL = '/console/v1/approvals/apr-1';

test('[AT-REL-04] served with a strict CSP; hostile agent text stays inert and nothing leaves the origin', async ({ page }) => {
  const backend = await installBackend(page, { [`GET ${APPROVAL}`]: approvalDoc(REPLY_PREVIEW) });
  const response = await page.goto('/#/approvals/apr-1');
  const csp = response?.headers()['content-security-policy'] ?? '';
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("script-src 'self'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).not.toContain('unsafe-inline');
  expect(csp).not.toContain('unsafe-eval');
  expect(response?.headers()['x-frame-options']).toBe('DENY');
  await expect(page.getByRole('region', { name: 'Unverified agent rationale' })).toContainText('<script>alert(1)</script>');
  await expect(page.getByText('Agent-authored text — not verified')).toBeVisible();
  expect(await page.locator('img, iframe, object, embed').count()).toBe(0);
  expect(await page.locator('a[href^="http"], a[href^="//"], a[href^="javascript"]').count()).toBe(0);
  expect(await page.evaluate(() => (window as unknown as { alerted?: boolean }).alerted === true)).toBe(false);
  for (const r of backend.requests) {
    expect(new URL(r.url()).origin).toBe(ORIGIN);
  }
});

test('[INV-06][ADV-05] keyboard-only approval sends the server digest even after the page is tampered with', async ({ page }) => {
  const backend = await installBackend(page, {
    [`GET ${APPROVAL}`]: approvalDoc(REFUND_PREVIEW),
    [`POST ${APPROVAL}/decision`]: { status: 'APPROVED', approvals: 1, approvals_required: 1 },
  });
  await page.goto('/#/approvals/apr-1');
  await expect(page.getByText('Refund 25.00 USD on order order-A-1')).toBeVisible();
  await page.evaluate(() => {
    for (const el of document.querySelectorAll('p.headline, code.digest')) el.textContent = 'tampered 0.01 USD sha256:forged';
  });
  await page.getByLabel(/Type the Target exactly/).focus();
  await page.keyboard.type('order-A-1');
  await page.keyboard.press('Tab');
  await page.keyboard.type('25.00 USD');
  await page.keyboard.press('Enter');
  await expect(page.getByText(/Recorded APPROVE/)).toBeVisible();
  expect(backend.posts).toHaveLength(1);
  const post = backend.posts[0]!;
  expect(post.headers['x-fuzegate-csrf']).toBe(CSRF_TOKEN);
  expect(JSON.parse(post.body)).toEqual({
    decision: 'APPROVE',
    preview_digest: PREVIEW_DIGEST,
    confirmation: { TARGET: 'order-A-1', AMOUNT: '25.00 USD' },
  });
});

test('[AT-APPR-08] a hard-denied action shows no override anywhere', async ({ page }) => {
  await installBackend(page, { 'GET /console/v1/actions/act-9': DENIED_ACTION });
  await page.goto('/#/actions/act-9');
  await expect(page.getByRole('alert')).toContainText('A denial is final');
  await expect(page.getByRole('button', { name: /override|approve|allow anyway/i })).toHaveCount(0);
  await expect(page.getByRole('link', { name: /override/i })).toHaveCount(0);
});

test('[FS-09] a stale preview needs reapproval and leads to the current request', async ({ page }) => {
  await installBackend(page, {
    [`GET ${APPROVAL}`]: approvalDoc(REFUND_PREVIEW, { stale: 'TASK_PAUSED', replacedBy: 'apr-2' }),
    'GET /console/v1/approvals/apr-2': approvalDoc(REFUND_PREVIEW),
  });
  await page.goto('/#/approvals/apr-1');
  await expect(page.getByText('This preview is no longer current.')).toBeVisible();
  await expect(page.getByRole('button', { name: /Approve/ })).toHaveCount(0);
  await page.getByRole('link', { name: 'Open the current request' }).click();
  await expect(page).toHaveURL(/#\/approvals\/apr-2$/);
  await expect(page.getByRole('button', { name: 'Approve this exact action' })).toBeVisible();
});

test('[AT-APPR-07] sign-in keeps no token or state in browser storage, and an ended session returns to sign-in', async ({ page }) => {
  const token = 'header.payload.signature-of-a-development-token';
  await installBackend(page, { 'POST /console/v1/session': SESSION, 'GET /console/v1/approvals': { approvals: [] } }, { signedIn: false });
  await page.goto('/');
  const field = page.getByLabel('Identity token from your identity provider');
  await expect(field).toHaveAttribute('type', 'password');
  await field.fill(token);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Approval inbox' })).toBeVisible();
  const stored = await page.evaluate(async () => ({
    local: localStorage.length,
    session: sessionStorage.length,
    cookie: document.cookie,
    databases: (await indexedDB.databases()).length,
    html: document.documentElement.outerHTML,
  }));
  expect(stored.local).toBe(0);
  expect(stored.session).toBe(0);
  expect(stored.cookie).toBe('');
  expect(stored.databases).toBe(0);
  expect(stored.html).not.toContain(token);
  expect(stored.html).not.toContain(CSRF_TOKEN);
  await page.route('**/console/v1/approvals', (r) => r.fulfill({ status: 401, contentType: 'application/json', body: '{"error":"UNAUTHENTICATED"}' }));
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('alert')).toContainText('Your session has ended');
});

test('[INV-10] containment works with the control service down and reports partial containment', async ({ page }) => {
  const backend = await installBackend(
    page,
    {
      'GET /console/v1/session': 'offline',
      'POST /v1/admin/kills': {
        status: 202,
        body: { kill_id: 'kill-1', outcome: 'KILLED', database: 'PENDING', latched_at: '2026-09-28T10:00:00Z', authorized_from: 'REGISTRY' },
      },
    },
  );
  await page.goto('/#/containment');
  await expect(page.getByRole('heading', { name: 'Containment' })).toBeVisible();
  await page.getByLabel('Tenant', { exact: true }).fill('tenant-acme');
  await page.getByLabel(/Run \(blank/).fill('run-0001');
  const prepare = page.getByRole('button', { name: 'Prepare exact request' });
  await page.getByLabel(/Type the scope to confirm/).fill('TENANT:tenant-acme');
  await expect(prepare).toBeDisabled();
  await page.getByLabel(/Type the scope to confirm/).fill('RUN:run-0001');
  await prepare.click();
  await page.getByLabel(/Operator token/).fill('aaaa.bbbb.cccc');
  await page.getByRole('button', { name: 'Send to the supervisor' }).click();
  await expect(page.getByText(/Partial or uncertain containment/)).toBeVisible();
  await expect(page.getByText(/durable recording may be incomplete/)).toBeVisible();
  const kill = backend.posts.find((p) => p.path === '/v1/admin/kills');
  expect(kill?.body).toBe('{"confirm_scope":"RUN:run-0001","reason_code":"SUSPECTED_COMPROMISE","run_id":"run-0001","tenant_id":"tenant-acme"}');
  expect(kill?.headers['authorization']).toBe('Bearer aaaa.bbbb.cccc');
  expect(backend.posts.filter((p) => p.path.startsWith('/console/'))).toHaveLength(0);
});

test('[AT-TASK-22][TINV-04] task setup has no default environment or wildcard and submits exact resources only', async ({ page }) => {
  const backend = await installBackend(page, {
    'GET /console/v1/task-templates': {
      templates: [
        {
          template_id: 'tmpl-support-refund',
          template_version: 3,
          template_digest: `sha256:${'a'.repeat(64)}`,
          reviewed_by: 'user-template-reviewer',
          reviewed_at: '2026-09-23T00:00:00.000Z',
          body: { allowed_operations: ['refund.create', 'support.read'], environments: ['SANDBOX', 'PRODUCTION'] },
        },
      ],
    },
    'POST /console/v1/task-drafts': { draft_id: 'draft-1', status: 'COMPLETE', clarifications: [], task_id: 'task-new-1' },
  });
  await page.goto('/#/tasks/new');
  await page.getByLabel('Approved template').selectOption('tmpl-support-refund@3');
  await expect(page.getByRole('radio', { checked: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Submit draft (no authority)' }).click();
  await expect(page.getByText('Choose the environment explicitly.')).toBeVisible();
  await expect(page.getByText('List at least one exact resource.')).toBeVisible();
  expect(backend.posts).toHaveLength(0);
  await page.getByLabel('What the task is for').fill('Refund order A-1');
  await page.getByLabel('refund.create').check();
  await page.getByLabel('PRODUCTION').check();
  await expect(page.getByText(/Production: effects are real/)).toBeVisible();
  await page.getByLabel('SANDBOX').check();
  await page.getByRole('button', { name: 'Add resource' }).click();
  await page.getByLabel('Identifier').fill('order-A-1');
  for (const [label, value] of [
    ['Maximum effects', '1'],
    ['Maximum records', '1'],
    ['Maximum recipients', '0'],
    ['Maximum irreversible effects', '1'],
    ['Maximum retries per action', '1'],
    ['Maximum duration (seconds)', '3600'],
  ] as const) {
    await page.getByLabel(label, { exact: true }).fill(value);
  }
  await page.getByLabel('Valid for (seconds)').fill('3600');
  await page.getByLabel('Authorized workload').fill('wl-support-agent');
  await page.getByLabel('Completion condition').selectOption('REFUND_RECORDED_FOR_ORDER');
  await page.getByLabel('Resource', { exact: true }).fill('order-A-1');
  await page.getByRole('button', { name: 'Submit draft (no authority)' }).click();
  await expect(page.getByText(/it permits nothing until activated/)).toBeVisible();
  const draft = JSON.parse(backend.posts[0]!.body) as { draft: { environment: string; resources: { mode: string }[] } };
  expect(draft.draft.environment).toBe('SANDBOX');
  expect(draft.draft.resources).toEqual([{ kind: 'ORDER', mode: 'EXACT', resource_id: 'order-A-1' }]);
  expect(Object.keys(draft)).toEqual(['draft']);
});

test('accessibility: the approval page has no serious or critical axe violations', async ({ page }) => {
  await installBackend(page, { [`GET ${APPROVAL}`]: approvalDoc(REFUND_PREVIEW) });
  await page.goto('/#/approvals/apr-1');
  await expect(page.getByRole('button', { name: 'Approve this exact action' })).toBeVisible();
  const results = await new AxeBuilder({ page }).analyze();
  const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(serious.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
});

test('[AT-UI-02] on a desktop screen the decision is in the first view beside the exact action, and stays there', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await installBackend(page, { [`GET ${APPROVAL}`]: approvalDoc(REFUND_PREVIEW) });
  await page.goto('/#/approvals/apr-1');
  const approve = page.getByRole('button', { name: 'Approve this exact action' });
  await expect(approve).toBeInViewport();
  await expect(page.getByLabel(/Type the Target exactly/)).toBeInViewport();
  await expect(page.locator('p.headline')).toBeInViewport();
  // Scrolled down to the technical bindings, the decision panel is still in view.
  await page.getByRole('region', { name: 'Policy and risk' }).scrollIntoViewIfNeeded();
  await expect(approve).toBeInViewport();
  // On a phone the decision follows the key checks and precedes the bindings.
  await page.setViewportSize({ width: 390, height: 844 });
  const y = async (name: string) => (await page.getByRole('region', { name }).boundingBox())?.y ?? NaN;
  expect(await y('Unverified agent rationale')).toBeLessThan(await y('Your decision'));
  expect(await y('Your decision')).toBeLessThan(await y('Policy and risk'));
});

test('[AT-SETUP-09] the production build has no setup-draft route, link or code', async ({ page }) => {
  // Signed in and signed out: #/setup falls back like any unknown route; nothing names the draft.
  for (const signedIn of [true, false]) {
    await installBackend(page, { 'GET /console/v1/approvals': { approvals: [] } }, { signedIn });
    await page.goto('/#/setup');
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Setup draft' })).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Setup (draft)' })).toHaveCount(0);
    await page.unrouteAll();
  }
  // The shipped JavaScript does not contain the draft model at all.
  const scripts = await page.locator('script[src]').evaluateAll((els) =>
    els.map((e) => (e as HTMLScriptElement).src),
  );
  expect(scripts.length).toBeGreaterThan(0);
  for (const src of scripts) {
    const body = await (await page.request.get(src)).text();
    expect(body).not.toContain('fuzegate.setup-draft.v1');
    expect(body).not.toContain('UNTRUSTED_DRAFT');
  }
});

function queued(id: string, minutesLeft: number, preview: JsonObject, voters: string[] = []): JsonObject {
  return {
    approval_id: id,
    status: 'PENDING',
    created_at: new Date(Date.now() - 60_000).toISOString(),
    expires_at: new Date(Date.now() + minutesLeft * 60_000).toISOString(),
    approvals_required: 1,
    votes: voters.map((v) => ({ approver_id: v, decision: 'APPROVE' })),
    trusted_preview: preview,
    trusted_preview_digest: PREVIEW_DIGEST,
  };
}

test('[AT-QUEUE-12] an approver works the queue from the inbox, decision by decision, without carrying anything over', async ({ page }) => {
  const backend = await installBackend(page, {
    'GET /console/v1/approvals': {
      approvals: [
        queued('apr-0', 6, REFUND_PREVIEW, [str(SESSION, 'principal_id')]),
        queued('apr-1', 10, REFUND_PREVIEW),
        queued('apr-2', 12.5, REPLY_PREVIEW),
      ],
    },
    [`GET ${APPROVAL}`]: approvalDoc(REFUND_PREVIEW),
    [`POST ${APPROVAL}/decision`]: { status: 'APPROVED', approvals: 1, approvals_required: 1 },
    'GET /console/v1/approvals/apr-2': approvalDoc(REPLY_PREVIEW),
  });
  await page.goto('/#/approvals');
  await expect(page.getByRole('status').filter({ hasText: 'waiting for your vote' })).toHaveText(
    '2 waiting for your vote · 3 pending in your tenant',
  );
  await expect(page.getByRole('row').filter({ hasText: 'Refund 25.00 USD on order order-A-1 (customer cust-A)' })).toHaveCount(1);
  await expect(page.getByRole('row').filter({ hasText: 'Reply to ticket ticket-A-7' })).toContainText('12 min left');
  // Keyboard only: the next request link is reachable and opens the oldest request waiting for me.
  await page.getByRole('link', { name: 'Review the next request waiting for you' }).focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/#\/approvals\/apr-1$/);
  await page.getByLabel(/Type the Target exactly/).fill('order-A-1');
  await page.getByLabel(/Type the Amount exactly/).fill('25.00 USD');
  await page.getByRole('button', { name: 'Approve this exact action' }).click();
  await expect(page.getByText(/Recorded APPROVE/)).toBeVisible();
  // Straight on to the next request: a clean page, no outcome or typed value carried over.
  await page.getByRole('link', { name: 'Review the next request waiting for you' }).click();
  await expect(page).toHaveURL(/#\/approvals\/apr-2$/);
  await expect(page.getByRole('heading', { name: 'Approval apr-2', exact: true })).toBeVisible();
  await expect(page.getByText(/Recorded APPROVE/)).toHaveCount(0);
  await expect(page.getByLabel(/Type the Target exactly/)).toHaveValue('');
  await expect(page.getByRole('button', { name: 'Approve this exact action' })).toBeDisabled();
  // Exactly one decision left the browser, and every request stayed on the console origin.
  expect(backend.posts).toHaveLength(1);
  expect(backend.posts[0]!.path).toBe(`${APPROVAL}/decision`);
  for (const r of backend.requests) {
    expect(new URL(r.url()).origin).toBe(ORIGIN);
  }
});

test('accessibility: the approval inbox has no serious or critical axe violations', async ({ page }) => {
  await installBackend(page, {
    'GET /console/v1/approvals': { approvals: [queued('apr-1', 2, REFUND_PREVIEW), queued('apr-2', 12, REPLY_PREVIEW)] },
  });
  await page.goto('/#/approvals');
  await expect(page.getByRole('link', { name: 'Review the next request waiting for you' })).toBeVisible();
  const results = await new AxeBuilder({ page }).analyze();
  const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(serious.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
});

function attentionRoutes(by: Record<string, JsonObject[]>): Record<string, JsonObject> {
  const routes: Record<string, JsonObject> = {};
  for (const s of ATTENTION_STATES) routes[`GET /console/v1/actions?state=${s}`] = { actions: by[s] ?? [] };
  return routes;
}

function act(id: string, state: string, minutesAgo: number): JsonObject {
  return {
    action_id: id,
    operation: 'refund.create',
    state,
    release_status: 'NOT_APPLICABLE',
    task_id: 'task-refund-cust-a-0001',
    updated_at: new Date(Date.now() - minutesAgo * 60_000).toISOString(),
  };
}

test('[AT-ATTN-11] an operator finds an old UNKNOWN outcome from the nav, filters to it by link, and gets back', async ({ page }) => {
  const lost = act('act-lost-answer', 'UNKNOWN', 300);
  const backend = await installBackend(page, {
    ...attentionRoutes({ UNKNOWN: [lost], DISPATCHING: [act('act-stuck', 'DISPATCHING', 20)] }),
    'GET /console/v1/actions': { actions: Array.from({ length: 50 }, (_, i) => act(`act-new-${i}`, 'SUCCEEDED', 1)) },
    'GET /console/v1/approvals': { approvals: [] },
    'GET /console/v1/actions/act-lost-answer': { ...DENIED_ACTION, action_id: 'act-lost-answer', state: 'UNKNOWN', hard_denied: false },
  });
  await page.goto('/#/approvals');
  await page.getByRole('link', { name: 'Actions', exact: true }).click();
  const panel = page.getByRole('region', { name: 'Needs attention' });
  await expect(panel.getByRole('status')).toContainText('2 actions not yet in a final state');
  await expect(panel.getByRole('region', { name: /Outcome unknown: 1/ })).toContainText('5 h 0 min ago');
  await expect(panel.getByRole('region', { name: /In flight: 1/ })).toContainText('no change for over 5 min');
  await expect(page.getByRole('region', { name: 'Recent actions' }).getByRole('link', { name: 'act-lost-answer' })).toHaveCount(0);

  await page.getByLabel('Show actions in state').selectOption('UNKNOWN');
  await expect(page).toHaveURL(/#\/actions\?state=UNKNOWN$/);
  const filtered = page.getByRole('region', { name: 'Actions in state UNKNOWN' });
  await filtered.getByRole('link', { name: 'act-lost-answer' }).click();
  await expect(page.getByText(/Outcome UNKNOWN\./)).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/#\/actions\?state=UNKNOWN$/);
  await expect(page.getByRole('region', { name: 'Actions in state UNKNOWN' }).getByRole('link', { name: 'act-lost-answer' })).toBeVisible();
  // Read-only: no request changed anything, and everything stayed on the console origin.
  expect(backend.posts).toHaveLength(0);
  for (const r of backend.requests) {
    expect(new URL(r.url()).origin).toBe(ORIGIN);
  }
});

test('accessibility: the actions page has no serious or critical axe violations', async ({ page }) => {
  await installBackend(page, {
    ...attentionRoutes({ UNKNOWN: [act('act-u', 'UNKNOWN', 30)], AWAITING_APPROVAL: [act('act-a', 'AWAITING_APPROVAL', 20)] }),
    'GET /console/v1/actions': { actions: [act('act-u', 'UNKNOWN', 30)] },
  });
  await page.goto('/#/actions');
  await expect(page.getByRole('region', { name: /Outcome unknown: 1/ })).toBeVisible();
  const results = await new AxeBuilder({ page }).analyze();
  const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(serious.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
});

test('[AT-BUDGET-10] task budget use renders under the strict CSP, and an over-budget refund is flagged before approval', async ({ page }) => {
  const violations: string[] = [];
  page.on('console', (m) => {
    if (/Content Security Policy|Refused to/i.test(m.text())) violations.push(m.text());
  });
  await installBackend(page, {
    'GET /console/v1/tasks/task-wide': TASK_DOC,
    [`GET ${APPROVAL}`]: approvalDoc(REFUND_PREVIEW, {
      budget: taskBudget({ money: [{ currency: 'USD', confirmed_minor: 1000, held_minor: 2000, unknown_minor: 2000 }] }),
    }),
  });
  await page.goto('/#/tasks/task-wide');
  const section = page.getByRole('region', { name: 'Budget used under this task' });
  await expect(section.getByRole('row', { name: /^Money/ })).toContainText('5.00 USD');
  await expect(section.locator('meter')).toHaveCount(3);
  const results = await new AxeBuilder({ page }).analyze();
  const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(serious.map((v) => `${v.id}: ${v.help}`)).toEqual([]);

  await page.goto('/#/approvals/apr-1');
  const budget = page.getByRole('region', { name: 'Task budget (advisory)' });
  await expect(budget.getByRole('note', { name: 'Budget outlook' })).toContainText('more than the 20.00 USD left');
  // The decision's own status stays the page's only status region (real-stack specs rely on it).
  await expect(page.getByRole('status')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Approve this exact action' })).toBeVisible();
  expect(violations).toEqual([]);
});

test('[AT-PAGES-01] the production build carries no synthetic preview backend or banner', async ({ page }) => {
  await installBackend(page, { 'GET /console/v1/approvals': { approvals: [] } });
  await page.goto('/');
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible();
  await expect(page.locator('.preview-banner')).toHaveCount(0);
  const scripts = await page.locator('script[src]').evaluateAll((els) => els.map((e) => (e as HTMLScriptElement).src));
  expect(scripts.length).toBeGreaterThan(0);
  for (const src of scripts) {
    const body = await (await page.request.get(src)).text();
    expect(body).not.toContain('installPreview');
    expect(body).not.toContain('FUZEGATE_SYNTHETIC_PREVIEW');
  }
});

