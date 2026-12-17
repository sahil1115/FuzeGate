import { readFileSync } from 'node:fs';
import { test, expect, type Page } from '@playwright/test';

type Case = { approval: string; action: string; order: string; amount: string };
type Fixture = { tokens: Record<string, string>; cases: Record<string, Case>; task: string;
  narrower: Record<string, unknown>; hostile: string };
const fixture = JSON.parse(readFileSync('/fixture.json', 'utf8')) as Fixture;
const hooks = process.env['FUZEGATE_E_HOOKS']!;
test.describe.configure({ mode: 'default' });

async function login(page: Page, human = 'alice') {
  await page.goto('/');
  await page.getByLabel('Identity token from your identity provider').fill(fixture.tokens[human]!);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('navigation', { name: 'Console' })).toBeVisible();
}
async function logout(page: Page) {
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByLabel('Identity token from your identity provider')).toBeVisible();
}
async function view(page: Page, name: string) {
  const c = fixture.cases[name]!;
  await page.goto(`/#/approvals/${c.approval}`);
  await expect(page.getByRole('heading', { name: `Approval ${c.approval}`, exact: true })).toBeVisible();
  return c;
}
async function approve(page: Page, c: Case) {
  await page.getByLabel(/Type the Target exactly/).fill(c.order);
  await page.getByLabel(/Type the Amount exactly/).fill(c.amount);
  await page.getByRole('button', { name: 'Approve this exact action', exact: true }).click();
}
async function api(page: Page, path: string, body?: unknown, csrf = true) {
  return page.evaluate(async ({ path, body, csrf }) => {
    const session = await (await fetch('/console/v1/session')).json() as { csrf_token: string };
    const response = await fetch(path, { method: body === undefined ? 'GET' : 'POST',
      headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-FuzeGate-CSRF': session.csrf_token } : {}) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: response.status, body: await response.json() as Record<string, unknown> };
  }, { path, body, csrf });
}
async function decision(page: Page, c: Case) {
  const doc = (await api(page, `/console/v1/approvals/${c.approval}`)).body;
  const approval = doc['approval'] as { trusted_preview_digest: string };
  return { decision: 'APPROVE', preview_digest: approval.trusted_preview_digest,
    confirmation: { TARGET: c.order, AMOUNT: c.amount } };
}
async function advance(page: Page, name: string) {
  const response = await page.request.post(`${hooks}/advance?${name}`);
  expect(response.status()).toBe(200);
  return await response.json() as { state: string; effects: Record<string, unknown>[] };
}

test('[AT-APPR-01][AT-REL-04] permitted approval, hostile rationale and duplicate submission', async ({ page }) => {
  const remote: string[] = [];
  page.on('request', r => { if (new URL(r.url()).hostname !== '127.0.0.1') remote.push(r.url()); });
  await login(page);
  const c = await view(page, 'permit');
  const region = page.getByRole('region', { name: 'Unverified agent rationale' });
  await expect(region).toContainText(fixture.hostile);
  await expect(region.locator('img,script,a,iframe')).toHaveCount(0);
  expect(await page.evaluate(() => Object.hasOwn(globalThis, 'hostileExecuted'))).toBe(false);
  const body = await decision(page, c);
  await approve(page, c);
  await expect(page.getByRole('status')).toContainText('Recorded APPROVE');
  expect((await api(page, `/console/v1/approvals/${c.approval}/decision`, body)).status).toBe(409);
  const first = await advance(page, 'permit');
  expect(first.effects).toHaveLength(1);
  expect(first.effects[0]).toMatchObject({ order_id: c.order, amount_minor: 2500 });
  expect((await advance(page, 'permit')).effects).toHaveLength(1);
  expect(remote).toEqual([]);
});
test('[AT-APPR-04] wrong role is denied by Java', async ({ page }) => {
  await login(page, 'carol');
  const c = await view(page, 'role');
  await approve(page, c);
  await expect(page.getByRole('alert')).toContainText('APPROVER_ROLE_MISSING');
  expect((await advance(page, 'role')).effects).toHaveLength(0);
});
test('[AT-APPR-04] initiating principal cannot self approve', async ({ page }) => {
  await login(page, 'initiator');
  const c = await view(page, 'self');
  await approve(page, c);
  await expect(page.getByRole('alert')).toContainText('SELF_APPROVAL');
  expect((await advance(page, 'self')).effects).toHaveLength(0);
});
test('[AT-APPR-04] dual control requires two distinct permitted humans', async ({ page }) => {
  await login(page);
  const c = await view(page, 'dual');
  await approve(page, c);
  await expect(page.getByRole('status')).toContainText('1 of 2');
  expect((await advance(page, 'dual')).effects).toHaveLength(0);
  await logout(page);
  await login(page, 'bob');
  await view(page, 'dual');
  await approve(page, c);
  await expect(page.getByRole('status')).toContainText('2 of 2');
  const result = await advance(page, 'dual');
  expect(result.effects).toHaveLength(1);
  expect(result.effects[0]).toMatchObject({ order_id: c.order, amount_minor: 7500 });
});
test('[ADV-05][INV-06] amount/content/digest tampering and CSRF/Origin fail closed', async ({ page }) => {
  await login(page);
  const c = await view(page, 'tamper');
  const body = await decision(page, c);
  const path = `/console/v1/approvals/${c.approval}/decision`;
  expect((await api(page, path, { ...body, amount: 1 })).status).toBe(400);
  expect((await api(page, path, { ...body, preview_digest: `sha256:${'0'.repeat(64)}` })).status).toBe(409);
  expect((await api(page, path, { ...body, confirmation: { TARGET: c.order, AMOUNT: '1.00 USD' } })).status).toBe(422);
  expect((await api(page, path, body, false)).status).toBe(403);
  const session = await api(page, '/console/v1/session');
  const cookie = (await page.context().cookies()).find(c => c.name === '__Host-fuzegate-console')!.value;
  for (const headers of [{ Origin: 'https://attacker.invalid' }, { Origin: 'http://127.0.0.1:4173', 'Sec-Fetch-Site': 'cross-site' }]) {
    const response = await page.request.post(path, { data: body,
      headers: { ...headers, Cookie: `__Host-fuzegate-console=${cookie}`, 'X-FuzeGate-CSRF': String(session.body['csrf_token']) } });
    expect(response.status()).toBe(403);
  }
  expect((await advance(page, 'tamper')).effects).toHaveLength(0);
});
test('[AT-ID-01] cross tenant approval/action/task access is absent', async ({ page }) => {
  await login(page, 'dave');
  const c = fixture.cases['tenant']!;
  for (const path of [`/console/v1/approvals/${c.approval}`, `/console/v1/actions/${c.action}`, `/console/v1/tasks/${fixture.task}`]) {
    expect((await api(page, path)).status).toBe(404);
  }
  expect((await advance(page, 'tenant')).effects).toHaveLength(0);
});
test('[AT-ID-01] a session expires with its short lived IdP token', async ({ page }) => {
  const token = await (await page.request.get(`${hooks}/expired`)).text();
  await page.goto('/');
  await page.getByLabel('Identity token from your identity provider').fill(token);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('navigation', { name: 'Console' })).toBeVisible();
  const status = () => page.evaluate(async () => (await fetch('/console/v1/session')).status);
  expect(await status()).toBe(200);
  await expect.poll(status, { timeout: 10_000 }).toBe(401);
  expect((await advance(page, 'tenant')).effects).toHaveLength(0);
});
test('[AT-TASK-30][AT-INTENT-04] UNKNOWN is visible despite a real provider effect', async ({ page }) => {
  await login(page);
  const c = await view(page, 'unknown');
  await approve(page, c);
  await expect(page.getByRole('status')).toContainText('Recorded APPROVE');
  const result = await advance(page, 'unknown');
  expect(result.state).toBe('UNKNOWN');
  expect(result.effects).toHaveLength(1);
  await page.goto(`/#/actions/${c.action}`);
  await expect(page.getByRole('alert')).toContainText('UNKNOWN');
});
test('[TASK-05][TINV-09] task amendment invalidates a stale action approval', async ({ page }) => {
  await login(page);
  const c = await view(page, 'stale');
  const old = await decision(page, c);
  const result = await api(page, `/console/v1/tasks/${fixture.task}/changes`, { proposed_contract: fixture.narrower, reason: 'E2_NARROW' });
  expect(result.status).toBe(200);
  expect(result.body['change_class']).toBe('NARROWING');
  await page.reload();
  await view(page, 'stale');
  await expect(page.getByRole('alert')).toContainText('no longer current');
  expect((await api(page, `/console/v1/approvals/${c.approval}/decision`, old)).status).toBe(409);
  expect((await advance(page, 'stale')).effects).toHaveLength(0);
});
test('[TINV-09][AT-TASK-30][AT-TASK-22] scope confirmation, activation role and stopped unresolved effects', async ({ page }) => {
  await login(page);
  expect((await api(page, `/console/v1/tasks/${fixture.task}/lifecycle`, { to_state: 'PAUSED', reason: 'E2_STOP' })).status).toBe(200);
  await page.goto(`/#/tasks/${fixture.task}`);
  await expect(page.getByText('PAUSED', { exact: true }).first()).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('UNKNOWN effect');
  const impact = (await api(page, `/console/v1/tasks/${fixture.task}/impact`)).body;
  const detail = impact['impact'] as { confirmation: Record<string, string>; after: { environment: string; resources: unknown[] } };
  expect(detail.after.environment).toBe('SANDBOX');
  expect(JSON.stringify(detail.after.resources)).toContain(fixture.cases['permit']!.order);
  const review = { decision: 'APPROVE', impact_digest: impact['impact_digest'], confirmation: detail.confirmation };
  const path = `/console/v1/tasks/${fixture.task}/activation-review`;
  expect((await api(page, path, { ...review, confirmation: { ...detail.confirmation, ENVIRONMENT: 'PRODUCTION' } })).status).toBe(422);
  await logout(page);
  await login(page, 'carol');
  expect((await api(page, path, review)).status).toBe(403);
  await logout(page);
  await login(page);
  await page.goto(`/#/tasks/${fixture.task}/review`);
  await expect(page.getByText(/separate from approving any action/)).toBeVisible();
  for (const [field, value] of Object.entries(detail.confirmation)) {
    await page.getByLabel(new RegExp(`Type ${field} exactly`)).fill(value);
  }
  await page.getByRole('button', { name: 'Approve these permissions', exact: true }).click();
  await expect(page.getByText(/Review recorded/)).toBeVisible();
  expect((await api(page, `/console/v1/tasks/${fixture.task}/lifecycle`, { to_state: 'PAUSED', reason: 'E2_FINAL_STOP' })).status).toBe(200);
  await page.goto('/#/tasks/new');
  await page.getByLabel('Approved template').selectOption({ index: 1 });
  await expect(page.getByRole('radio', { checked: true })).toHaveCount(0);
});
