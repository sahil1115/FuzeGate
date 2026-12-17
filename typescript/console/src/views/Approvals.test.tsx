import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { JsonObject } from '../api/http';
import { setCsrfToken } from '../api/http';
import {
  approvalDoc,
  HOSTILE,
  NOTICE_ITEM_PENDING,
  NOTICE_ITEM_UNKNOWN,
  noticeAvailable,
  noticeStatus,
  PREVIEW_DIGEST,
  REFUND_PREVIEW,
  REPLY_PREVIEW,
  taskBudget,
} from '../test/fixtures';
import { mockServer } from '../test/server';
import { ApprovalDetail, ApprovalInbox } from './Approvals';

const PATH = '/console/v1/approvals/apr-1';

describe('approval detail', () => {
  it('[AT-APPR-01][AT-REL-04] shows the exact trusted refund and keeps agent text inert and separate', async () => {
    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW) });
    const { container } = render(<ApprovalDetail id="apr-1" />);
    const exact = await screen.findByRole('region', { name: 'Exact action: refund' });
    expect(exact).toHaveTextContent('Refund 25.00 USD on order order-A-1');
    expect(exact).toHaveTextContent('ORIGINAL_PAYMENT_INSTRUMENT · pay-A-1');
    expect(exact).toHaveTextContent('Refundable before50.00 USD');
    expect(exact).toHaveTextContent('Refundable after25.00 USD');
    expect(screen.getByRole('region', { name: /Task context/ })).toHaveTextContent('task-refund-cust-a-0001');
    expect(screen.getByRole('region', { name: /Effect ceiling/ })).toHaveTextContent('This effect cannot be undone.');
    expect(screen.getByRole('region', { name: 'Policy and risk' })).toHaveTextContent('Policy revision7');
    const rationale = screen.getByRole('region', { name: 'Unverified agent rationale' });
    expect(rationale).toHaveTextContent('did not verify it');
    expect(rationale).toHaveTextContent('<script>alert(1)</script>');
    expect(rationale).toHaveTextContent('[U+202E]');
    // No markup from agent text became elements; no link, image or script exists anywhere.
    expect(container.querySelectorAll('img, script, iframe, object, embed')).toHaveLength(0);
    expect(within(rationale).queryAllByRole('link')).toHaveLength(0);
    expect(exact).not.toHaveTextContent(HOSTILE.slice(0, 10));
  });

  it('[INV-06][ADV-05] sends only the verdict, the server digest and typed values, even after page edits', async () => {
    setCsrfToken('csrf-test-token');
    const calls = mockServer({
      [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW),
      [`POST ${PATH}/decision`]: { status: 'APPROVED', approvals: 1, approvals_required: 1 },
    });
    const user = userEvent.setup();
    render(<ApprovalDetail id="apr-1" />);
    const approve = await screen.findByRole('button', { name: 'Approve this exact action' });
    expect(approve).toBeDisabled();
    // A hostile extension rewrites the visible amount and digest on the page.
    const headline = screen.getByText(/Refund/, { selector: 'p.headline' });
    headline.textContent = 'Refund 0.01 USD on order order-B-1';
    for (const code of document.querySelectorAll('code.digest')) code.textContent = 'sha256:forged';
    await user.type(screen.getByLabelText(/Type the Target exactly/), 'order-A-1');
    await user.type(screen.getByLabelText(/Type the Amount exactly/), '25.00 USD');
    expect(approve).toBeEnabled();
    await user.click(approve);
    await screen.findByText(/Recorded APPROVE/);
    const post = calls.find((c) => c.method === 'POST');
    expect(post).toBeDefined();
    expect(post!.headers['x-fuzegate-csrf']).toBe('csrf-test-token');
    expect(JSON.parse(post!.body)).toEqual({
      decision: 'APPROVE',
      preview_digest: PREVIEW_DIGEST,
      confirmation: { TARGET: 'order-A-1', AMOUNT: '25.00 USD' },
    });
  });

  it('[FS-09] a stale preview offers no decision and points to the current request', async () => {
    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { stale: 'TASK_PAUSED', replacedBy: 'apr-2' }) });
    render(<ApprovalDetail id="apr-1" />);
    const alert = await screen.findByText(/This preview is no longer current/);
    expect(alert.closest('[role="alert"]')).toHaveTextContent('TASK_PAUSED');
    expect(screen.getByRole('link', { name: 'Open the current request' })).toHaveAttribute('href', '#/approvals/apr-2');
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /override/i })).toBeNull();
  });

  it('[AT-REL-01] a reply preview keeps reference bindings, template, label and declassification visible', async () => {
    mockServer({ [`GET ${PATH}`]: approvalDoc(REPLY_PREVIEW) });
    const { container } = render(<ApprovalDetail id="apr-1" />);
    const reply = await screen.findByRole('region', { name: 'Exact action: customer reply' });
    expect(reply).toHaveTextContent('Reply to ticket ticket-A-7 using template refund_confirmation.v1');
    expect(reply).toHaveTextContent('from the ticket; not chosen by the agent');
    expect(reply).toHaveTextContent('pii_abcdefghijklmnopqrstuvwxyz');
    expect(reply).toHaveTextContent('dcl-0001');
    expect(reply).toHaveTextContent('Value binding');
    expect(reply).toHaveTextContent('UNTRUSTED_CONTENT');
    expect(within(reply).getByText('Agent-authored text — not verified')).toBeInTheDocument();
    expect(reply).toHaveTextContent('https://attacker.example/pay');
    expect(within(reply).queryAllByRole('link')).toHaveLength(0);
    expect(container.querySelectorAll('img, script')).toHaveLength(0);
  });

  it('[AT-APPR-07] warns without MFA and shows the server refusal instead of a result', async () => {
    setCsrfToken('csrf-test-token');
    mockServer({
      [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { mfa: false }),
      [`POST ${PATH}/decision`]: () => ({ status: 403, body: { error: 'MFA_REQUIRED' } }),
    });
    const user = userEvent.setup();
    render(<ApprovalDetail id="apr-1" />);
    expect(await screen.findByText(/Your sign-in carries no MFA/)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Type the Target exactly/), 'order-A-1');
    await user.type(screen.getByLabelText(/Type the Amount exactly/), '25.00 USD');
    await user.click(screen.getByRole('button', { name: 'Approve this exact action' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('needs multi-factor authentication');
    expect(screen.queryByText(/Recorded APPROVE/)).toBeNull();
  });

  it('[AT-UI-01] puts the request summary and the decision before the technical bindings, adding no live region', async () => {
    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW) });
    const { container } = render(<ApprovalDetail id="apr-1" />);
    const exact = await screen.findByRole('region', { name: 'Exact action: refund' });
    // The summary states the request and its risk before anything else.
    const summary = container.querySelector('.decision-summary');
    expect(summary).not.toBeNull();
    expect(summary).toHaveTextContent('Refund 25.00 USD');
    expect(summary).toHaveTextContent('Order order-A-1 · customer cust-A');
    const facts = within(summary as HTMLElement).getByRole('list', { name: 'Request facts' });
    expect(facts).toHaveTextContent('PENDING');
    expect(facts).toHaveTextContent('Cannot be undone');
    expect(facts).toHaveTextContent('Tier PRIVILEGED · MFA required');
    expect(facts).toHaveTextContent('0 of 1 approvals');
    // Document order: exact action, then the decision, then the bindings (also the narrow-screen order).
    const decision = screen.getByRole('region', { name: 'Your decision' });
    const policy = screen.getByRole('region', { name: 'Policy and risk' });
    const taskState = screen.getByRole('region', { name: 'Current task state' });
    const precedes = (a: Element, b: Element) =>
      (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
    expect(precedes(exact, decision)).toBe(true);
    expect(precedes(screen.getByRole('region', { name: 'Unverified agent rationale' }), decision)).toBe(true);
    expect(precedes(decision, policy)).toBe(true);
    expect(precedes(decision, taskState)).toBe(true);
    // The digest the decision binds is shown beside the decision.
    expect(container.querySelector('.ws-rail code.digest')).not.toBeNull();
    // Each trusted section is rendered exactly once across the split preview.
    expect(screen.getAllByRole('region', { name: 'Exact action: refund' })).toHaveLength(1);
    expect(screen.getAllByRole('region', { name: 'Identity, versions and binding' })).toHaveLength(1);
    // Real-stack specs rely on the page having no status or alert region before a decision.
    expect(screen.queryAllByRole('status')).toHaveLength(0);
    expect(screen.queryAllByRole('alert')).toHaveLength(0);
  });
});

const NOTICE = 'Other unresolved refunds for this order';
const FORBIDDEN = /\bsafe\b|duplicate prevented|no duplicates|guarantee|verified/i;

describe('LUW-P1 advisory notice of unresolved same-target refunds', () => {
  it('[AT-PRN-20] lists other unresolved refunds with plain, non-promissory wording', async () => {
    mockServer({
      [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, {
        notice: noticeAvailable([NOTICE_ITEM_UNKNOWN, NOTICE_ITEM_PENDING], true),
      }),
    });
    render(<ApprovalDetail id="apr-1" />);
    const notice = await screen.findByRole('region', { name: NOTICE });
    expect(notice).toHaveTextContent('When checked at 2026-10-08T07:00:00.000Z');
    expect(notice).toHaveTextContent('2 or more other refund actions for this order or its payment');
    expect(notice).toHaveTextContent('may already have refunded the customer, or may still do so');
    expect(notice).toHaveTextContent('This request is a separate refund action.');
    expect(notice).toHaveTextContent('a request that reaches reservation is denied and nothing is sent');
    expect(notice).toHaveTextContent('under the approval policy that applies then');
    expect(notice.textContent).not.toMatch(/does not merge or block/i);
    expect(notice).toHaveTextContent(
      'Outcome unknown: the provider may already have made this refund; FuzeGate is still reconciling it.',
    );
    expect(notice).toHaveTextContent('Showing the 10 most recent; there are more.');
    expect(within(notice).getByRole('link', { name: 'act-u2' })).toHaveAttribute('href', '#/actions/act-u2');
    expect(within(notice).getByRole('link', { name: 'act-p3' })).toHaveAttribute('href', '#/actions/act-p3');
    expect(notice).toHaveTextContent('10.00 USD');
    expect(notice).toHaveTextContent('HELD_UNKNOWN');
    expect(notice).toHaveTextContent('same task');
    expect(notice).toHaveTextContent('another task');
    expect(notice.textContent).not.toMatch(FORBIDDEN);
    // The notice is outside the trusted preview: the exact-action section never shows it.
    const exact = screen.getByRole('region', { name: 'Exact action: refund' });
    expect(exact).not.toHaveTextContent('act-u2');
  });

  it('[AT-PRN-21] an unavailable, malformed or missing check is never shown as "none"', async () => {
    const cases: [string, JsonObject | undefined, RegExp][] = [
      ['unavailable', noticeStatus('UNAVAILABLE'), /could not check for other unresolved refunds/],
      ['malformed', { ...noticeAvailable([NOTICE_ITEM_UNKNOWN]), items: 'none' }, /could not check/],
      ['unknown status', noticeStatus('MAYBE'), /could not check/],
      ['missing', undefined, /This check was not performed\./],
    ];
    for (const [label, notice, expected] of cases) {
      mockServer({
        [`GET ${PATH}`]: notice === undefined ? approvalDoc(REFUND_PREVIEW) : approvalDoc(REFUND_PREVIEW, { notice }),
      });
      const { unmount } = render(<ApprovalDetail id="apr-1" />);
      const region = await screen.findByRole('region', { name: NOTICE });
      expect(region.textContent, label).toMatch(expected);
      expect(region.textContent, label).not.toMatch(/found no other/);
      if (notice !== undefined) {
        expect(region, label).toHaveTextContent('This does not mean there are none.');
      }
      expect(within(region).queryAllByRole('link'), label).toHaveLength(0);
      unmount();
    }
  });

  it('[AT-PRN-22] an empty check keeps its caveats; no-role and non-refund cases reveal nothing', async () => {
    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { notice: noticeAvailable([]) }) });
    const first = render(<ApprovalDetail id="apr-1" />);
    const empty = await screen.findByRole('region', { name: NOTICE });
    expect(empty).toHaveTextContent(
      'When checked at 2026-10-08T07:00:00.000Z, FuzeGate found no other unresolved refund actions for this order or its payment.',
    );
    expect(empty).toHaveTextContent('No unresolved budget hold in this observation.');
    expect(empty).toHaveTextContent('This covers refunds made through FuzeGate only');
    expect(empty).toHaveTextContent('the absence of a hold does not establish that a refund never happened');
    expect(empty.textContent).not.toMatch(/does not prevent repeated refunds/i);
    expect(empty.textContent).not.toMatch(FORBIDDEN);
    first.unmount();

    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { notice: noticeStatus('NOT_AUTHORIZED') }) });
    const second = render(<ApprovalDetail id="apr-1" />);
    const denied = await screen.findByRole('region', { name: NOTICE });
    expect(denied).toHaveTextContent('Only refund approvers can see this check.');
    expect(denied).not.toHaveTextContent(/found no other/);
    expect(within(denied).queryAllByRole('link')).toHaveLength(0);
    second.unmount();

    mockServer({ [`GET ${PATH}`]: approvalDoc(REPLY_PREVIEW, { notice: noticeStatus('NOT_APPLICABLE') }) });
    render(<ApprovalDetail id="apr-1" />);
    await screen.findByRole('region', { name: 'Exact action: customer reply' });
    expect(screen.queryByRole('region', { name: NOTICE })).toBeNull();
  });

  it('[AT-PRN-23][INV-06] the decision payload and button eligibility do not depend on the notice', async () => {
    setCsrfToken('csrf-test-token');
    const notices: (JsonObject | undefined)[] = [
      noticeAvailable([NOTICE_ITEM_UNKNOWN], true),
      noticeAvailable([]),
      noticeStatus('UNAVAILABLE'),
      noticeStatus('NOT_AUTHORIZED'),
      undefined,
    ];
    for (const notice of notices) {
      const calls = mockServer({
        [`GET ${PATH}`]: notice === undefined ? approvalDoc(REFUND_PREVIEW) : approvalDoc(REFUND_PREVIEW, { notice }),
        [`POST ${PATH}/decision`]: { status: 'PENDING', approvals: 1, approvals_required: 2 },
      });
      const user = userEvent.setup();
      const { unmount } = render(<ApprovalDetail id="apr-1" />);
      const approve = await screen.findByRole('button', { name: 'Approve this exact action' });
      expect(approve).toBeDisabled();
      expect(screen.getByRole('button', { name: 'Deny' })).toBeEnabled();
      await user.type(screen.getByLabelText(/Type the Target exactly/), 'order-A-1');
      await user.type(screen.getByLabelText(/Type the Amount exactly/), '25.00 USD');
      expect(approve).toBeEnabled();
      await user.click(approve);
      await screen.findByText(/Recorded APPROVE/);
      const post = calls.find((c) => c.method === 'POST');
      expect(post).toBeDefined();
      expect(JSON.parse(post!.body)).toEqual({
        decision: 'APPROVE',
        preview_digest: PREVIEW_DIGEST,
        confirmation: { TARGET: 'order-A-1', AMOUNT: '25.00 USD' },
      });
      unmount();
    }
  });
});

describe('LUW-P1 follow-up: notice count wording', () => {
  const SEPARATE = 'This request is a separate refund action. FuzeGate allows one refund at a time';
  const item = (n: number): JsonObject => ({
    ...NOTICE_ITEM_PENDING,
    action_id: `act-w${String(n).padStart(2, '0')}`,
    created_at: `2026-10-08T06:${String(59 - n).padStart(2, '0')}:00.000Z`,
  });

  async function noticeFor(items: JsonObject[], truncated: boolean): Promise<HTMLElement> {
    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { notice: noticeAvailable(items, truncated) }) });
    render(<ApprovalDetail id="apr-1" />);
    return screen.findByRole('region', { name: NOTICE });
  }

  it('[AT-PRN-24] exactly one item reads "1 other refund action ... that has not reached"', async () => {
    const notice = await noticeFor([item(1)], false);
    expect(notice).toHaveTextContent(
      'FuzeGate found 1 other refund action for this order or its payment that has not reached a final outcome.',
    );
    expect(notice).toHaveTextContent('may already have refunded the customer, or may still do so');
    expect(notice).toHaveTextContent(SEPARATE);
    expect(notice).not.toHaveTextContent('Showing the 10 most recent');
  });

  it('[AT-PRN-24] several items keep the plural "actions ... that have not reached"', async () => {
    const notice = await noticeFor([item(1), item(2)], false);
    expect(notice).toHaveTextContent(
      'FuzeGate found 2 other refund actions for this order or its payment that have not reached a final outcome.',
    );
    expect(notice).toHaveTextContent(SEPARATE);
    expect(notice).not.toHaveTextContent('Showing the 10 most recent');
  });

  it('[AT-PRN-24] a full truncated page keeps "10 or more ... actions that have" and the truncation line', async () => {
    const notice = await noticeFor(
      Array.from({ length: 10 }, (_, i) => item(i + 1)),
      true,
    );
    expect(notice).toHaveTextContent(
      'FuzeGate found 10 or more other refund actions for this order or its payment that have not reached a final outcome.',
    );
    expect(notice).toHaveTextContent(SEPARATE);
    expect(notice).toHaveTextContent('Showing the 10 most recent; there are more.');
  });
});

describe('LUW-P2 notice wording', () => {
  it('[AT-P2-20] explains the bounded rule, classifies items as observed, and keeps every caveat', async () => {
    mockServer({
      [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, {
        notice: noticeAvailable([NOTICE_ITEM_UNKNOWN, NOTICE_ITEM_PENDING]),
      }),
    });
    render(<ApprovalDetail id="apr-1" />);
    const notice = await screen.findByRole('region', { name: NOTICE });
    // The bounded rule, in plain language, scoped to refunds through FuzeGate.
    expect(notice).toHaveTextContent('This request is a separate refund action.');
    expect(notice).toHaveTextContent(
      'FuzeGate allows one refund at a time for the same registered destination and the same order or payment',
    );
    expect(notice).toHaveTextContent('while another refund still holds its budget hold (HELD or HELD_UNKNOWN)');
    expect(notice).toHaveTextContent('a request that reaches reservation is denied and nothing is sent');
    expect(notice).toHaveTextContent('proposed again after the other refund is resolved');
    expect(notice).toHaveTextContent('under the approval policy that applies then');
    expect(notice).toHaveTextContent('covers refunds made through FuzeGate only');
    expect(notice).toHaveTextContent('does not cover refunds made outside FuzeGate');
    // Classification is an observation, not a guaranteed current state.
    expect(notice).toHaveTextContent('shown as observed at 2026-10-08T07:00:00.000Z');
    expect(notice).toHaveTextContent('its state may have changed since');
    const rows = within(notice).getAllByRole('listitem');
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('Holds an unresolved budget hold in this observation (HELD_UNKNOWN)');
    expect(rows[1]).toHaveTextContent('No unresolved budget hold in this observation');
    expect(rows[1]).not.toHaveTextContent('Holds an unresolved budget hold');
    // Every uncertainty caveat stays; the superseded promises are gone.
    expect(notice).toHaveTextContent('may already have refunded the customer, or may still do so');
    expect(notice).toHaveTextContent('Outcome unknown: the provider may already have made this refund');
    expect(notice.textContent).not.toMatch(/does not merge or block/i);
    expect(notice.textContent).not.toMatch(/Approval may permit another refund/i);
    expect(notice.textContent).not.toMatch(/\bsafe\b|prevent(s|ed)? duplicates|guarantee|exactly once|verified/i);
  });
});

function queued(id: string, minutesLeft: number, voters: string[] = [], preview: JsonObject = REFUND_PREVIEW): JsonObject {
  return {
    approval_id: id,
    status: 'PENDING',
    created_at: new Date(Date.now() - 60_000).toISOString(),
    expires_at: new Date(Date.now() + minutesLeft * 60_000).toISOString(),
    approvals_required: 2,
    votes: voters.map((v) => ({ approver_id: v, decision: 'APPROVE' })),
    trusted_preview: preview,
    trusted_preview_digest: PREVIEW_DIGEST,
  };
}

describe('approval queue', () => {
  it('[AT-QUEUE-08] the inbox names each exact action, its votes and time left, and leads to the next request for me', async () => {
    const hostileReply = { ...REPLY_PREVIEW, target: { kind: 'TICKET', ticket_id: '<img src=x onerror=alert(1)>', customer_id: 'cust-A' } };
    mockServer({
      'GET /console/v1/approvals': {
        approvals: [
          queued('apr-1', 10, ['user-alice']),
          queued('apr-2', 2.5, [], hostileReply),
          queued('apr-3', -1),
          queued('apr-4', 12, ['user-bob']),
        ],
      },
    });
    const user = userEvent.setup();
    const { container } = render(<ApprovalInbox principal="user-alice" />);
    const status = await screen.findByText(/waiting for your vote/);
    expect(status).toHaveTextContent('2 waiting for your vote · 4 pending in your tenant');
    // By default only requests waiting for my vote: not the one I voted on, not the expired one.
    let rows = within(screen.getByRole('table')).getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getAllByRole('link')[0]!.textContent)).toEqual(['apr-2', 'apr-4']);
    expect(rows[0]).toHaveTextContent('Reply to ticket <img src=x onerror=alert(1)> with template refund_confirmation.v1');
    expect(rows[0]).toHaveTextContent('Expiring soon: 2 min left');
    expect(rows[1]).toHaveTextContent('Refund 25.00 USD on order order-A-1 (customer cust-A)');
    expect(rows[1]).toHaveTextContent('1 of 2');
    expect(container.querySelectorAll('img, script')).toHaveLength(0);
    // The oldest request still waiting for me is offered first.
    expect(screen.getByRole('link', { name: 'Review the next request waiting for you' })).toHaveAttribute('href', '#/approvals/apr-2');
    // Clearing the filter shows everything, marked as voted or expired.
    await user.click(screen.getByLabelText('Only requests waiting for my vote'));
    rows = within(screen.getByRole('table')).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(4);
    expect(rows[0]).toHaveTextContent('1 of 2 · you voted');
    expect(rows[2]).toHaveTextContent('expired');
    // No bulk decision exists anywhere in the queue.
    expect(screen.queryByRole('button', { name: /approve|deny/i })).toBeNull();
  });

  it('[AT-UI-04] the inbox leads with the queue at a glance and one next step, counting only what waits for me', async () => {
    const eur = { ...REFUND_PREVIEW, amount: { minor_units: 1050, currency: 'EUR' } };
    const broken = { ...REFUND_PREVIEW, amount: { minor_units: 'lots', currency: 'USD' } };
    mockServer({
      'GET /console/v1/approvals': {
        approvals: [
          queued('apr-1', 10, ['user-alice']), // voted by me: not waiting
          queued('apr-2', 2.5, [], REPLY_PREVIEW), // waiting, expiring soon, not a refund
          queued('apr-3', -1), // expired: not waiting
          queued('apr-4', 12, ['user-bob']), // waiting, 25.00 USD
          queued('apr-5', 8), // waiting, 25.00 USD
          queued('apr-6', 9, [], eur), // waiting, 10.50 EUR
          queued('apr-7', 11, [], broken), // waiting, unreadable amount
        ],
      },
    });
    render(<ApprovalInbox principal="user-alice" />);
    const stats = await screen.findByRole('list', { name: 'Queue at a glance' });
    const stat = (label: string) => within(stats).getByText(label).parentElement?.textContent ?? '';
    expect(stat('Waiting for you')).toBe('Waiting for you5');
    expect(stat('Expiring within 3 min')).toBe('Expiring within 3 min1');
    expect(stat('Refunds waiting for you')).toBe(
      'Refunds waiting for you10.50 EUR + 50.00 USDand 1 amount(s) that could not be read',
    );
    expect(stat('Pending in your tenant')).toBe('Pending in your tenant7');
    // The live count for assistive technology is unchanged.
    expect(screen.getByRole('status')).toHaveTextContent('5 waiting for your vote · 7 pending in your tenant');
    // One primary next step: the oldest request still waiting for me, summarised from its trusted preview.
    const upNext = screen.getByRole('region', { name: 'Up next' });
    expect(upNext).toHaveTextContent('Reply to ticket ticket-A-7');
    expect(within(upNext).getByRole('list', { name: 'Next request facts' })).toHaveTextContent('Expiring soon');
    expect(within(upNext).getByRole('link', { name: 'Review the next request waiting for you' })).toHaveAttribute(
      'href',
      '#/approvals/apr-2',
    );
    // Each row opens its own request; still no bulk or inline decision.
    expect(screen.getByRole('link', { name: 'Review apr-5' })).toHaveAttribute('href', '#/approvals/apr-5');
    expect(screen.queryByRole('button', { name: /approve|deny/i })).toBeNull();
  });

  it('[AT-UI-05] Up next keeps oldest-first order but flags a request that will lapse sooner', async () => {
    const later = { ...REFUND_PREVIEW, target: { ...(REFUND_PREVIEW['target'] as JsonObject), order_id: 'order-A-9' } };
    mockServer({
      'GET /console/v1/approvals': {
        approvals: [queued('apr-1', 10), queued('apr-2', 2.5, [], later), queued('apr-3', 1.5, ['user-alice'])],
      },
    });
    const { unmount } = render(<ApprovalInbox principal="user-alice" />);
    const upNext = await screen.findByRole('region', { name: 'Up next' });
    expect(within(upNext).getByRole('link', { name: 'Review the next request waiting for you' })).toHaveAttribute(
      'href',
      '#/approvals/apr-1',
    );
    // apr-3 expires first but I already voted on it, so only apr-2 is flagged.
    const sooner = within(upNext).getByRole('link', { name: 'Refund 25.00 USD on order order-A-9 (customer cust-A)' });
    expect(sooner).toHaveAttribute('href', '#/approvals/apr-2');
    expect(sooner.closest('p')).toHaveTextContent('Expiring sooner: Refund 25.00 USD on order order-A-9 (customer cust-A) (Expiring soon: 2 min left)');
    unmount();
    // When the next request is itself the soonest to lapse, nothing else is flagged.
    mockServer({ 'GET /console/v1/approvals': { approvals: [queued('apr-2', 2.5, [], later), queued('apr-1', 10)] } });
    render(<ApprovalInbox principal="user-alice" />);
    expect(await screen.findByRole('region', { name: 'Up next' })).not.toHaveTextContent('Expiring sooner');
  });

  it('[AT-QUEUE-09] when nothing waits for me the inbox says so instead of showing an empty table', async () => {
    mockServer({ 'GET /console/v1/approvals': { approvals: [queued('apr-1', 10, ['user-alice'])] } });
    render(<ApprovalInbox principal="user-alice" />);
    expect(await screen.findByText(/Nothing is waiting for your vote/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /next request/ })).toBeNull();
  });

  it('[AT-QUEUE-10] after a decision the approver is offered the next request, never the one just decided', async () => {
    setCsrfToken('csrf-test-token');
    mockServer({
      [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW),
      [`POST ${PATH}/decision`]: { status: 'DENIED', approvals: 0, approvals_required: 1 },
      'GET /console/v1/approvals': { approvals: [queued('apr-1', 10), queued('apr-7', 9)] },
    });
    const user = userEvent.setup();
    render(<ApprovalDetail id="apr-1" principal="user-alice" />);
    await user.click(await screen.findByRole('button', { name: 'Deny' }));
    const next = await screen.findByRole('link', { name: 'Review the next request waiting for you' });
    expect(next).toHaveAttribute('href', '#/approvals/apr-7');
    expect(next.closest('[role="status"]')).toHaveTextContent('Recorded DENY');
  });

  it('[AT-QUEUE-11] a closed request points to the inbox when nothing else is waiting', async () => {
    mockServer({
      [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { status: 'EXPIRED' }),
      'GET /console/v1/approvals': { approvals: [queued('apr-1', -1)] },
    });
    render(<ApprovalDetail id="apr-1" principal="user-alice" />);
    expect(await screen.findByText(/No other request is waiting for your vote/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Back to the approval inbox' })).toHaveAttribute('href', '#/approvals');
  });
});

describe('task budget on the approval page', () => {
  it('[AT-UI-03] the summary flags an over-budget refund, never claims a fit it could not check, and drops the flag once closed', async () => {
    const facts = async () => {
      const summary = await screen.findByRole('list', { name: 'Request facts' });
      return summary.textContent;
    };
    const over = taskBudget({
      money: [{ currency: 'USD', confirmed_minor: 1000, held_minor: 2000, unknown_minor: 2000 }],
      effects: [1, 1, 1, 0],
    });
    const cases: [string, JsonObject, RegExp, RegExp][] = [
      ['over', approvalDoc(REFUND_PREVIEW, { budget: over }), /Over the task budget/, /Within the task budget/],
      ['fits', approvalDoc(REFUND_PREVIEW), /Within the task budget/, /Over the task budget/],
      ['unreadable', approvalDoc(REFUND_PREVIEW, { budget: { schema_version: 'other' } }), /^(?!.*task budget)/, /task budget/],
      ['closed', approvalDoc(REFUND_PREVIEW, { budget: over, status: 'APPROVED' }), /^(?!.*task budget)/, /task budget/],
    ];
    for (const [label, doc, present, absent] of cases) {
      mockServer({ [`GET ${PATH}`]: doc });
      const { unmount } = render(<ApprovalDetail id="apr-1" />);
      const text = await facts();
      expect(text, label).toMatch(present);
      expect(text, label).not.toMatch(absent);
      if (label === 'over') {
        expect(within(screen.getByRole('list', { name: 'Request facts' })).getByText('Over the task budget')).toHaveClass('alarm');
      }
      unmount();
    }
  });

  it('[AT-BUDGET-08] an open refund request says what approving it would leave under the task limit', async () => {
    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW) });
    render(<ApprovalDetail id="apr-1" />);
    const section = await screen.findByRole('region', { name: 'Task budget (advisory)' });
    expect(within(section).getByRole('note', { name: 'Budget outlook' })).toHaveTextContent(
      "If approved and sent, this 25.00 USD refund would leave 15.00 USD of the task's 50.00 USD limit.",
    );
    expect(within(section).getByRole('row', { name: /^Money/ })).toHaveTextContent('40.00 USD');
  });

  it('[AT-BUDGET-08][AT-BUDGET-09] a refund larger than what is left is flagged, and the flag never enters the decision', async () => {
    setCsrfToken('csrf-test-token');
    const budget = taskBudget({
      money: [{ currency: 'USD', confirmed_minor: 1000, held_minor: 2000, unknown_minor: 2000 }],
      effects: [1, 1, 1, 0],
    });
    const calls = mockServer({
      [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { budget }),
      [`POST ${PATH}/decision`]: { status: 'APPROVED', approvals: 1, approvals_required: 1 },
    });
    const user = userEvent.setup();
    render(<ApprovalDetail id="apr-1" />);
    const section = await screen.findByRole('region', { name: 'Task budget (advisory)' });
    const outlook = within(section).getByRole('note', { name: 'Budget outlook' });
    expect(outlook).toHaveTextContent('This 25.00 USD refund is more than the 20.00 USD left under the task');
    expect(outlook).toHaveTextContent('FuzeGate will refuse it when it reserves budget');
    expect(outlook).toHaveTextContent('some with an UNKNOWN outcome');
    expect(outlook).toHaveTextContent('only a reviewed task change can');
    // The page's own status and alerts stay unambiguous: the budget adds no live region.
    expect(within(section).queryAllByRole('alert')).toHaveLength(0);
    expect(within(section).queryAllByRole('status')).toHaveLength(0);
    expect(within(section).queryByText(/If approved and sent/)).toBeNull();
    // Advisory only: the decision stays the approver's, and the backend decides the budget.
    await user.type(screen.getByLabelText(/Type the Target exactly/), 'order-A-1');
    await user.type(screen.getByLabelText(/Type the Amount exactly/), '25.00 USD');
    await user.click(screen.getByRole('button', { name: 'Approve this exact action' }));
    await screen.findByText(/Recorded APPROVE/);
    expect(screen.getByRole('status')).toHaveTextContent('Recorded APPROVE');
    const post = calls.find((c) => c.method === 'POST');
    expect(JSON.parse(post!.body)).toEqual({
      decision: 'APPROVE',
      preview_digest: PREVIEW_DIGEST,
      confirmation: { TARGET: 'order-A-1', AMOUNT: '25.00 USD' },
    });
  });

  it('[AT-BUDGET-08] closed requests, replies and an unavailable observation show no outlook', async () => {
    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { status: 'APPROVED' }) });
    const first = render(<ApprovalDetail id="apr-1" />);
    let section = await screen.findByRole('region', { name: 'Task budget (advisory)' });
    expect(within(section).getByRole('table')).toBeInTheDocument();
    expect(section).not.toHaveTextContent('If approved');
    first.unmount();

    mockServer({ [`GET ${PATH}`]: approvalDoc(REPLY_PREVIEW) });
    const second = render(<ApprovalDetail id="apr-1" />);
    section = await screen.findByRole('region', { name: 'Task budget (advisory)' });
    expect(section).not.toHaveTextContent('If approved');
    second.unmount();

    mockServer({ [`GET ${PATH}`]: approvalDoc(REFUND_PREVIEW, { budget: null }) });
    render(<ApprovalDetail id="apr-1" />);
    section = await screen.findByRole('region', { name: 'Task budget (advisory)' });
    expect(section).toHaveTextContent('This does not mean budget is left');
    expect(section).not.toHaveTextContent('If approved');
    expect(screen.getByRole('button', { name: 'Approve this exact action' })).toBeInTheDocument();
  });
});
