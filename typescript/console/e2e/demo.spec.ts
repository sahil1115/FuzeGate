import { expect, test } from '@playwright/test';
import { readFileSync, writeFileSync } from 'node:fs';

// Local demo walkthrough (DEMO-02) against the RUNNING demo: the real console, the real Java
// control gateway (session cookie, CSRF, Origin) and the real supervisor admin route. Nothing is
// routed or substituted; responses are only observed. Tokens are read from mounted files, typed
// into the page once and never written to the results.

function env(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') throw new Error(`missing ${name}`);
  return value;
}

function tokenFrom(variable: string): string {
  return readFileSync(env(variable), 'utf8').trim();
}

function record(name: string, value: unknown): void {
  writeFileSync(`${env('FUZEGATE_DEMO_RESULTS')}/${name}.json`, JSON.stringify(value, null, 1), { flag: 'wx' });
}

test('[DEMO-BRW-01] a separate approver signs in and approves the exact refund preview', async ({ page }) => {
  const approval = env('FUZEGATE_DEMO_APPROVAL');
  await page.goto('/');
  await page.getByLabel('Identity token from your identity provider').fill(tokenFrom('FUZEGATE_DEMO_HUMAN_TOKEN_FILE'));
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('navigation', { name: 'Console' })).toBeVisible();
  await page.goto(`/#/approvals/${approval}`);
  await expect(page.getByRole('heading', { name: `Approval ${approval}`, exact: true })).toBeVisible();
  await page.getByLabel(/Type the Target exactly/).fill(env('FUZEGATE_DEMO_ORDER'));
  await page.getByLabel(/Type the Amount exactly/).fill(env('FUZEGATE_DEMO_AMOUNT'));
  const decided = page.waitForResponse((r) => r.url().endsWith(`/console/v1/approvals/${approval}/decision`));
  await page.getByRole('button', { name: 'Approve this exact action', exact: true }).click();
  const response = await decided;
  await expect(page.getByRole('status')).toContainText('Recorded APPROVE');
  record('approval-decision', { http: response.status(), body: (await response.json()) as unknown });
});

test('[DEMO-BRW-02] an operator sends the exact tenant kill through the Containment view', async ({ page }) => {
  const tenant = env('FUZEGATE_DEMO_TENANT');
  await page.goto('/#/containment');
  await page.locator('#c-tenant').fill(tenant);
  await page.getByLabel(/Type the scope to confirm/).fill(`TENANT:${tenant}`);
  await page.getByRole('button', { name: 'Prepare exact request', exact: true }).click();
  await expect(page.getByText('POST /v1/admin/kills')).toBeVisible();
  // The console prepares exactly the bytes the operator's single-use token was minted for.
  await expect(page.getByText(env('FUZEGATE_DEMO_KILL_BODY'), { exact: true })).toBeVisible();
  await page.getByLabel(/Operator token/).fill(tokenFrom('FUZEGATE_DEMO_OPERATOR_TOKEN_FILE'));
  const sent = page.waitForResponse((r) => r.url().endsWith('/v1/admin/kills') && r.request().method() === 'POST');
  await page.getByRole('button', { name: 'Send to the supervisor', exact: true }).click();
  const response = await sent;
  await expect(page.getByRole('heading', { name: 'Supervisor answer', exact: true }).first()).toBeVisible();
  await expect(page.getByLabel(/Operator token/)).toHaveValue('');
  record('kill-answer', { http: response.status(), body: (await response.json()) as unknown });
});

test('[DEMO-CTS-20] an approver sees tenant containment change after an operator kill', async ({ page }) => {
  const tenant = env('FUZEGATE_DEMO_TENANT');
  const panel = page.getByRole('region', { name: 'Tenant containment' });
  await page.goto('/');
  await page.getByLabel('Identity token from your identity provider').fill(tokenFrom('FUZEGATE_DEMO_HUMAN_TOKEN_FILE'));
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('navigation', { name: 'Console' })).toBeVisible();
  const first = page.waitForResponse((r) => r.url().endsWith('/console/v1/tenant-containment'));
  await page.goto('/#/tasks');
  const before = await first;
  await expect(panel).toContainText('Tenant containment permits actions');
  await expect(panel).toContainText('checked independently for every action');
  record('containment-before', {
    http: before.status(),
    cache_control: before.headers()['cache-control'],
    body: (await before.json()) as unknown,
  });

  await page.goto('/#/containment');
  await page.locator('#c-tenant').fill(tenant);
  await page.getByLabel(/Type the scope to confirm/).fill(`TENANT:${tenant}`);
  await page.getByRole('button', { name: 'Prepare exact request', exact: true }).click();
  await expect(page.getByText(env('FUZEGATE_DEMO_KILL_BODY'), { exact: true })).toBeVisible();
  await page.getByLabel(/Operator token/).fill(tokenFrom('FUZEGATE_DEMO_OPERATOR_TOKEN_FILE'));
  const sent = page.waitForResponse((r) => r.url().endsWith('/v1/admin/kills') && r.request().method() === 'POST');
  await page.getByRole('button', { name: 'Send to the supervisor', exact: true }).click();
  const kill = await sent;
  await expect(page.getByLabel(/Operator token/)).toHaveValue('');
  record('kill-answer', { http: kill.status(), body: (await kill.json()) as unknown });

  await page.goto('/#/tasks');
  // Manual refresh until the observation reflects the committed kill (bounded).
  await expect(async () => {
    await panel.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect(panel).toContainText('Tenant containment prevents actions', { timeout: 2_000 });
  }).toPass({ timeout: 30_000, intervals: [1_000] });
  await expect(panel).toContainText('halted by an operator kill');
  const after = page.waitForResponse((r) => r.url().endsWith('/console/v1/tenant-containment'));
  await panel.getByRole('button', { name: 'Refresh', exact: true }).click();
  const observed = await after;
  record('containment-after', {
    http: observed.status(),
    cache_control: observed.headers()['cache-control'],
    body: (await observed.json()) as unknown,
  });
});

test('[LUW-BRW-01] the approver pauses the task on the Tasks page and the earlier preview becomes stale', async ({ page }) => {
  const task = env('FUZEGATE_DEMO_TASK');
  const approval = env('FUZEGATE_DEMO_APPROVAL');
  const approve = page.getByRole('button', { name: 'Approve this exact action', exact: true });
  const stale = page.getByRole('alert').filter({ hasText: 'This preview is no longer current' });
  await page.goto('/');
  await page.getByLabel('Identity token from your identity provider').fill(tokenFrom('FUZEGATE_DEMO_HUMAN_TOKEN_FILE'));
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('navigation', { name: 'Console' })).toBeVisible();
  // Before the pause: the trusted preview is current and decidable (no decision is made here).
  await page.goto(`/#/approvals/${approval}`);
  await expect(page.getByRole('heading', { name: `Approval ${approval}`, exact: true })).toBeVisible();
  await expect(approve).toBeVisible();
  await expect(stale).toHaveCount(0);

  await page.goto(`/#/tasks/${task}`);
  await page.getByRole('group', { name: 'Lifecycle changes' }).getByRole('button', { name: 'Pause', exact: true }).click();
  await expect(page.locator('#lifecycle-reason')).toHaveValue('OPERATOR_PAUSE');
  const confirm = page.getByRole('button', { name: 'Confirm paused', exact: true });
  await expect(confirm).toBeDisabled();
  await page.getByLabel(/Type the task id to confirm/).fill(task);
  const changed = page.waitForResponse((r) => r.url().endsWith(`/console/v1/tasks/${task}/lifecycle`) && r.request().method() === 'POST');
  await confirm.click();
  const response = await changed;
  await expect(page.getByRole('status').filter({ hasText: 'Task is now' })).toContainText('PAUSED');
  record('pause-answer', { http: response.status(), body: (await response.json()) as unknown });

  // Revisit the approval, then reload it: the stale banner is what the page shows on (re)load.
  await page.goto(`/#/approvals/${approval}`);
  await expect(stale).toContainText('TASK_PAUSED');
  await expect(approve).toHaveCount(0);
  await page.reload();
  await expect(stale).toContainText('TASK_PAUSED');
  await expect(approve).toHaveCount(0);
  record('stale-approval-page', { banner: await stale.innerText(), decision_offered: await approve.count() });
});

test('[LUW-BRW-02] the console Actions view states an UNKNOWN outcome and its held reservation', async ({ page }) => {
  const action = env('FUZEGATE_DEMO_ACTION');
  await page.goto('/');
  await page.getByLabel('Identity token from your identity provider').fill(tokenFrom('FUZEGATE_DEMO_HUMAN_TOKEN_FILE'));
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('navigation', { name: 'Console' })).toBeVisible();
  const read = page.waitForResponse((r) => r.url().endsWith(`/console/v1/actions/${action}`));
  await page.goto(`/#/actions/${action}`);
  const response = await read;
  const body = (await response.json()) as { state?: string; reservation?: { state?: string } };
  const banner = page.getByRole('alert').filter({ hasText: 'Outcome UNKNOWN' });
  await expect(banner).toContainText('may or may not have happened');
  await expect(banner).toContainText('never resent');
  await expect(page.getByText('HELD_UNKNOWN', { exact: true })).toBeVisible();
  record('unknown-action-page', {
    http: response.status(),
    state: body.state,
    reservation_state: body.reservation?.state,
    banner: await banner.innerText(),
  });
});

test('[LUW-BRW-03] the approver denies a new-key duplicate on the real approval page', async ({ page }) => {
  const approval = env('FUZEGATE_DEMO_APPROVAL');
  const original = env('FUZEGATE_DEMO_ORIGINAL');
  await page.goto('/');
  await page.getByLabel('Identity token from your identity provider').fill(tokenFrom('FUZEGATE_DEMO_HUMAN_TOKEN_FILE'));
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('navigation', { name: 'Console' })).toBeVisible();
  await page.goto(`/#/approvals/${approval}`);
  await expect(page.getByRole('heading', { name: `Approval ${approval}`, exact: true })).toBeVisible();
  const deny = page.getByRole('button', { name: 'Deny', exact: true });
  await expect(deny).toBeVisible();
  // LUW-P1: the advisory notice, outside the trusted preview, names the unresolved original.
  const notice = page.getByRole('region', { name: 'Other unresolved refunds for this order' });
  await expect(notice).toBeVisible();
  await expect(notice).toContainText(original);
  await expect(notice).toContainText('may already have made this refund');
  // LUW-P2 (P2-B): the notice lists the original as UNKNOWN / HELD_UNKNOWN, states the implemented rule,
  // its scope (same registered destination, order or payment), the unresolved-hold condition, the
  // re-proposal requirement and its limits, and labels the classification and timestamp as observations.
  await expect(notice).toContainText('Holds an unresolved budget hold in this observation (HELD_UNKNOWN)');
  await expect(notice).toContainText('Outcome unknown');
  await expect(notice).toContainText(
    'FuzeGate allows one refund at a time for the same registered destination and the same order or payment',
  );
  await expect(notice).toContainText('while another refund still holds its budget hold (HELD or HELD_UNKNOWN)');
  await expect(notice).toContainText('a request that reaches reservation is denied and nothing is sent');
  await expect(notice).toContainText(
    'proposed again after the other refund is resolved, under the approval policy that applies then',
  );
  await expect(notice).toContainText('covers refunds made through FuzeGate only');
  await expect(notice).toContainText(
    'does not cover refunds made outside FuzeGate or the same charge under other identifiers',
  );
  await expect(notice).toContainText('When checked at');
  await expect(notice).toContainText('Each action below is shown as observed at');
  await expect(notice).toContainText('its state may have changed since');
  // The trusted preview stays separate: it is its own region, never contains the notice or the original.
  const preview = page.getByRole('region', { name: 'Exact action: refund', exact: true });
  await expect(preview).toBeVisible();
  await expect(preview).not.toContainText(original);
  await expect(preview.getByRole('region', { name: 'Other unresolved refunds for this order' })).toHaveCount(0);
  const noticeText = await notice.innerText();
  const previewExcludesOriginal = !(await preview.innerText()).includes(original);
  const mentioned = (await page.content()).includes(original);
  const decided = page.waitForResponse(
    (r) => r.url().endsWith(`/console/v1/approvals/${approval}/decision`) && r.request().method() === 'POST',
  );
  await deny.click();
  const response = await decided;
  const status = page.getByRole('status').filter({ hasText: 'Recorded DENY' });
  await expect(status).toContainText('DENIED');
  record('deny-page', {
    http: response.status(),
    decision: (await response.json()) as unknown,
    status_text: await status.innerText(),
    original_mentioned: mentioned,
    preview_excludes_original: previewExcludesOriginal,
    notice_text: noticeText,
  });
});
