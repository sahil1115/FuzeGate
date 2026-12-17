import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { DENIED_ACTION, taskBudget } from '../test/fixtures';
import { mockServer } from '../test/server';
import { ATTENTION_STATES } from '../actions/attention';
import type { JsonObject } from '../api/http';
import { ActionDetail, ActionList } from './Actions';

describe('action detail', () => {
  it('[AT-APPR-08] a hard deny is final and offers no override control', async () => {
    mockServer({ 'GET /console/v1/actions/act-9': DENIED_ACTION });
    render(<ActionDetail id="act-9" />);
    const banner = await screen.findByRole('alert');
    expect(banner).toHaveTextContent('A denial is final');
    expect(banner).toHaveTextContent('no override');
    expect(screen.queryAllByRole('button').filter((b) => /override|approve|allow|retry/i.test(b.textContent))).toHaveLength(0);
    expect(screen.getByRole('region', { name: /Timeline/ })).toHaveTextContent('POLICY_DENY');
    expect(screen.getByRole('region', { name: 'Evidence references' })).toHaveTextContent('Digest references only.');
  });

  it('[AT-TASK-30] an UNKNOWN outcome is stated plainly with its held reservation', async () => {
    mockServer({
      'GET /console/v1/actions/act-u': {
        ...DENIED_ACTION,
        action_id: 'act-u',
        state: 'UNKNOWN',
        hard_denied: false,
        reservation: { reservation_id: 'res-1', state: 'HELD_UNKNOWN', expires_at: '2026-09-29T00:00:00.000Z', body: { quantities: [] } },
        effect: { effect_class: 'MONEY_MOVEMENT', status: 'UNKNOWN', records: 1, irreversible: true, recorded_at: '2026-09-28T10:02:00.000Z' },
      },
    });
    render(<ActionDetail id="act-u" />);
    expect(await screen.findByText(/Outcome UNKNOWN\./)).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Budget reservation' })).toHaveTextContent('⚠ HELD_UNKNOWN');
    expect(screen.getByRole('region', { name: 'Recorded effect' })).toHaveTextContent('⚠ UNKNOWN');
  });
});

const CASE: JsonObject = {
  ...DENIED_ACTION,
  action_id: 'act-case',
  state: 'UNKNOWN',
  hard_denied: false,
  timeline: [
    { seq: 1, from_state: 'PROPOSED', to_state: 'VALIDATED', actor: 'BROKER', reason_code: 'TO_VALIDATED', occurred_at: '2026-09-28T10:00:10.000Z' },
    { seq: 2, from_state: 'RESERVED', to_state: 'INTENT_COMMITTED', actor: 'BROKER', reason_code: 'INTENT', occurred_at: '2026-09-28T10:00:20.000Z', trace_note: 'TRACE_KEPT' },
    { seq: 3, from_state: 'INTENT_COMMITTED', to_state: 'UNKNOWN', actor: 'EXECUTOR', reason_code: 'TIMEOUT', occurred_at: '2026-09-28T10:00:30.000Z' },
  ],
  task_binding: { task_id: 'task-a', contract_version: 1, lifecycle_generation: 2, contract_digest: 'sha256:' + 'c'.repeat(64), binding_extra: 'BINDING_KEPT' },
  task: {
    task_id: 'task-a',
    available: true,
    lifecycle_state: 'PAUSED',
    lifecycle_generation: 3,
    contract_version: 2,
    accepts_new_effects: false,
    queued: 0,
    committed_unsent: 0,
    in_flight: 0,
    unknown: 1,
    established: 2,
    held_reservations: 1,
    reconciliation_status: 'OUTSTANDING',
    future_count: 7,
    budget: taskBudget({
      money: [{ currency: 'USD', confirmed_minor: 1000, held_minor: 2500, unknown_minor: 2500 }],
      effects: [1, 1, 1, 0],
    }),
  },
  reservation: { reservation_id: 'res-1', state: 'HELD_UNKNOWN', expires_at: '2026-09-29T00:00:00.000Z', body: { quantities: [{ kind: 'MONEY' }] } },
  effect: {
    effect_class: 'MONEY_MOVEMENT',
    status: 'UNKNOWN',
    records: 1,
    irreversible: true,
    recorded_at: '2026-09-28T10:00:30.000Z',
    amount: { minor_units: 2500, currency: 'USD' },
    provider_ref: 'PROVIDER_KEPT',
  },
  approvals: [
    { approval_id: 'apr-old', status: 'APPROVED', tier: 'PRIVILEGED', approvals_required: 1, created_at: '2026-09-28T09:59:00.000Z', expires_at: '2026-09-28T10:14:00.000Z' },
    { approval_id: 'apr-new', status: 'PENDING', tier: 'PRIVILEGED', approvals_required: 2, created_at: '2026-09-28T10:00:00.000Z', expires_at: '2026-09-28T10:15:00.000Z', vote_note: 'VOTE_KEPT' },
  ],
  attempts: [{ attempt_number: 1, executor_id: 'exec-1', claimed_at: '2026-09-28T10:00:25.000Z' }],
};

describe('action case file', () => {
  it('[AT-UI-10] the action reads as a case file: verdict, next step, journey, and every field kept', async () => {
    mockServer({ 'GET /console/v1/actions/act-case': CASE });
    render(<ActionDetail id="act-case" />);
    const alert = await screen.findByRole('alert');
    // One alert only: the verdict is the page's single alert.
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(alert).toHaveTextContent('Outcome UNKNOWN. The effect may or may not have happened.');
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Action act-case');
    // The next step is a link to the exact pending request; the page itself acts on nothing.
    expect(screen.getByRole('link', { name: 'Review approval apr-new' })).toHaveAttribute('href', '#/approvals/apr-new');
    expect(screen.getByRole('link', { name: 'Open task task-a' })).toHaveAttribute('href', '#/tasks/task-a');
    expect(screen.getByRole('link', { name: 'Every UNKNOWN outcome' })).toHaveAttribute('href', '#/actions?state=UNKNOWN');
    expect(screen.queryAllByRole('button')).toHaveLength(0);

    const glance = screen.getByRole('list', { name: 'Action at a glance' });
    expect(within(glance).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      'At stake25.00 USDRecorded effect ⚠ UNKNOWN · irreversible',
      expect.stringMatching(/^Last change.+proposed .+ ago$/),
      'Approvals1 pendingA human decision is needed before anything is sent',
      'Execution attempts1Last claimed by exec-1',
    ]);

    const steps = within(screen.getByRole('list', { name: 'State transitions' })).getAllByRole('listitem');
    expect(steps.map((li) => li.textContent)).toEqual([
      'PROPOSED10:00:00',
      'VALIDATED10:00:10by BROKERTO_VALIDATED',
      'INTENT_COMMITTED10:00:20by BROKERINTENTrecorded from RESERVEDtrace_note TRACE_KEPT',
      '⚠ UNKNOWN10:00:30by EXECUTORTIMEOUT',
      'Not final yetNext: RECONCILED, by the reconciler only, on authoritative evidence',
    ]);
    expect(steps[3]).toHaveAttribute('aria-current', 'step');

    const effect = screen.getByRole('region', { name: 'Recorded effect' });
    expect(effect).toHaveTextContent('Amount25.00 USD');
    expect(effect).toHaveTextContent('IrreversibleYes, it cannot be undone');
    expect(effect).toHaveTextContent('provider_ref PROVIDER_KEPT');
    // The reservation body has no money amount here, so it is shown verbatim.
    const reservation = screen.getByRole('region', { name: 'Budget reservation' });
    expect(within(reservation).getByLabelText('Reservation')).toHaveTextContent('kindMONEY');
    expect(screen.getAllByText('HELD_UNKNOWN', { exact: true })).toHaveLength(1);

    const approvals = screen.getByRole('region', { name: 'Approvals' });
    expect(approvals).toHaveTextContent('needs 2 approvals');
    expect(approvals).toHaveTextContent('vote_note VOTE_KEPT');
    expect(within(screen.getByRole('region', { name: 'Execution attempts' })).getByRole('table')).toHaveTextContent('1exec-12026-09-28T10:00:25.000Z');

    // The bound task: as recorded on the action, and as it is now, with the change called out.
    const bound = screen.getByRole('region', { name: 'Task binding' });
    expect(bound).toHaveTextContent('binding_extra BINDING_KEPT');
    expect(bound).toHaveTextContent('The task has changed since this action was bound: it is now at contract version 2, lifecycle generation 3.');
    expect(within(bound).getByRole('list', { name: 'Task now' })).toHaveTextContent('Lifecycle PAUSEDAccepts no new effects');
    expect(within(bound).getByRole('list', { name: 'Task budget' })).toHaveTextContent('Money left15.00 USDof 50.00 USD · 10.00 USD used · 25.00 USD held (25.00 USD UNKNOWN)');
    expect(bound).toHaveTextContent('future_count 7');
    expect(within(bound).getByLabelText('Current task state')).toHaveTextContent('future_count7');
  });

  it('[AT-UI-11] an unreadable task status, budget or history is never shown as safe', async () => {
    mockServer({
      'GET /console/v1/actions/act-a': {
        ...CASE,
        action_id: 'act-a',
        state: 'AWAITING_APPROVAL',
        timeline: 'not a list',
        task: { ...(CASE['task'] as JsonObject), budget: { schema_version: 'something-else' } },
      },
      'GET /console/v1/actions/act-b': { ...CASE, action_id: 'act-b', task: { task_id: 'task-a', available: false } },
    });
    const { unmount } = render(<ActionDetail id="act-a" />);
    const bound = await screen.findByRole('region', { name: 'Task binding' });
    expect(screen.queryAllByRole('alert')).toHaveLength(0);
    expect(within(bound).getByRole('list', { name: 'Task budget' }).textContent).toBe(
      'Budget leftNot availableThis does not mean budget is left.',
    );
    // A history this view cannot read is shown as it is, not as a journey.
    const timeline = screen.getByRole('region', { name: /Timeline/ });
    expect(within(timeline).queryByRole('list', { name: 'State transitions' })).toBeNull();
    expect(timeline).toHaveTextContent('not a list');
    unmount();
    render(<ActionDetail id="act-b" />);
    const unavailable = await screen.findByRole('region', { name: 'Task binding' });
    expect(unavailable).toHaveTextContent("The task's current status is not available. This does not mean it is active.");
    expect(unavailable).not.toHaveTextContent('Money left');
    expect(unavailable).not.toHaveTextContent('Accepts new effects');
    expect(unavailable).not.toHaveTextContent('has changed since');
  });
});

function act(id: string, state: string, minutesAgo: number, task = 'task-refund-cust-a-0001'): JsonObject {
  return {
    action_id: id,
    operation: 'refund.create',
    state,
    release_status: 'NOT_APPLICABLE',
    task_id: task,
    updated_at: new Date(Date.now() - minutesAgo * 60_000).toISOString(),
  };
}

function backend(by: Partial<Record<string, JsonObject[] | 'fail'>>, recent: JsonObject[] = []) {
  const routes: Record<string, JsonObject | (() => { status: number; body: JsonObject })> = {
    'GET /console/v1/actions': { actions: recent },
  };
  for (const s of ATTENTION_STATES) {
    const v = by[s];
    routes[`GET /console/v1/actions?state=${s}`] =
      v === 'fail' ? () => ({ status: 503, body: { error: 'SERVICE_UNAVAILABLE' } }) : { actions: v ?? [] };
  }
  return mockServer(routes);
}

describe('actions needing attention', () => {
  it('[AT-ATTN-07] an UNKNOWN outcome that fell off the recent list is still shown, with stuck in-flight work flagged', async () => {
    const recent = Array.from({ length: 50 }, (_, i) => act(`act-new-${i}`, 'SUCCEEDED', 1));
    backend(
      {
        UNKNOWN: [act('act-lost-answer', 'UNKNOWN', 300)],
        DISPATCHING: [act('act-stuck', 'DISPATCHING', 20)],
        AWAITING_APPROVAL: [act('act-wait', 'AWAITING_APPROVAL', 2)],
      },
      recent,
    );
    render(<ActionList />);
    const panel = await screen.findByRole('region', { name: 'Needs attention' });
    expect(await within(panel).findByText(/3 actions not yet in a final state/)).toBeInTheDocument();
    const unknown = within(panel).getByRole('region', { name: /Outcome unknown: 1/ });
    expect(within(unknown).getByRole('link', { name: 'act-lost-answer' })).toHaveAttribute('href', '#/actions/act-lost-answer');
    expect(unknown).toHaveTextContent('5 h 0 min ago');
    expect(unknown).toHaveTextContent('never resent');
    const inFlight = within(panel).getByRole('region', { name: /In flight: 1/ });
    expect(inFlight).toHaveTextContent('1 with no change for over 5 min');
    expect(within(panel).getByRole('region', { name: /Waiting for approval: 1/ })).not.toHaveTextContent('no change for over');
    // Empty groups are not shown; the recent list below says it is capped.
    expect(within(panel).queryByRole('region', { name: /Being prepared/ })).toBeNull();
    const list = screen.getByRole('region', { name: 'Recent actions' });
    expect(await within(list).findByText(/Showing the 50 most recently changed/)).toBeInTheDocument();
    expect(within(list).queryByText('act-lost-answer')).toBeNull();
    // Nothing on this page can act on an action.
    expect(screen.queryAllByRole('button').map((b) => b.textContent)).toEqual(['Refresh']);
  });

  it('[AT-ATTN-12] one refresh reloads the panel and the list together, so they never disagree', async () => {
    let state = 'AWAITING_APPROVAL';
    const routes: Record<string, JsonObject | (() => { status: number; body: JsonObject })> = {
      'GET /console/v1/actions': () => ({ status: 200, body: { actions: [act('act-x', state, 1)] } }),
    };
    for (const s of ATTENTION_STATES) {
      routes[`GET /console/v1/actions?state=${s}`] = () => ({
        status: 200,
        body: { actions: s === state ? [act('act-x', state, 1)] : [] },
      });
    }
    mockServer(routes);
    const user = userEvent.setup();
    render(<ActionList />);
    const panel = await screen.findByRole('region', { name: 'Needs attention' });
    await within(panel).findByRole('region', { name: /Waiting for approval: 1/ });
    const list = screen.getByRole('region', { name: 'Recent actions' });
    const table = await within(list).findByRole('table');
    expect(table).toHaveTextContent('AWAITING_APPROVAL');
    state = 'UNKNOWN';
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    await within(panel).findByRole('region', { name: /Outcome unknown: 1/ });
    expect(within(panel).queryByRole('region', { name: /Waiting for approval/ })).toBeNull();
    const after = await within(list).findByRole('table');
    expect(after).toHaveTextContent('UNKNOWN');
    expect(after).not.toHaveTextContent('AWAITING_APPROVAL');
  });

  it('[AT-ATTN-08] if any state cannot be read the page never claims all clear', async () => {
    backend({ UNKNOWN: 'fail' });
    render(<ActionList />);
    const panel = await screen.findByRole('region', { name: 'Needs attention' });
    expect(await within(panel).findByText(/Some states could not be checked/)).toBeInTheDocument();
    expect(within(panel).queryByText(/Nothing is in progress/)).toBeNull();
    expect(within(panel).getByRole('alert')).toHaveTextContent('Could not check UNKNOWN');
  });

  it('[AT-ATTN-09] when every state was read and nothing is open, it says so', async () => {
    backend({});
    render(<ActionList />);
    expect(await screen.findByText(/Nothing is in progress or unresolved/)).toBeInTheDocument();
  });

  it('[AT-ATTN-10] a state filter asks the server for that state only; an unknown state asks nothing', async () => {
    const calls = mockServer({ 'GET /console/v1/actions?state=UNKNOWN': { actions: [act('act-u', 'UNKNOWN', 9)] } });
    const { unmount } = render(<ActionList state="UNKNOWN" />);
    const list = await screen.findByRole('region', { name: 'Actions in state UNKNOWN' });
    expect(await within(list).findByRole('link', { name: 'act-u' })).toBeInTheDocument();
    expect(within(list).getByRole('link', { name: 'task-refund-cust-a-0001' })).toHaveAttribute('href', '#/tasks/task-refund-cust-a-0001');
    expect(screen.getByLabelText('Show actions in state')).toHaveValue('UNKNOWN');
    expect(calls.map((c) => c.path)).toEqual(['/console/v1/actions?state=UNKNOWN']);
    unmount();
    calls.length = 0;
    render(<ActionList state="BOGUS" />);
    expect(await screen.findByRole('alert')).toHaveTextContent('There is no action state named BOGUS');
    expect(calls).toHaveLength(0);
  });
});
