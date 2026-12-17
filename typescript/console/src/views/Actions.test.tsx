import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { DENIED_ACTION } from '../test/fixtures';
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
