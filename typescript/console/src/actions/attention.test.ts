import { describe, expect, it } from 'vitest';
import type { JsonObject } from '../api/http';
import { parseRoute } from '../router';
import { mockServer } from '../test/server';
import {
  ATTENTION_STATES,
  describeAge,
  GROUPS,
  groupViews,
  isActionState,
  PAGE_LIMIT,
  readAttention,
  type StateRead,
} from './attention';

const NOW = Date.parse('2026-12-17T12:00:00.000Z');

function action(id: string, state: string, minutesAgo: number): JsonObject {
  return {
    action_id: id,
    operation: 'refund.create',
    state,
    release_status: 'NOT_APPLICABLE',
    task_id: 'task-1',
    updated_at: new Date(NOW - minutesAgo * 60_000).toISOString(),
  };
}

function reads(by: Partial<Record<string, JsonObject[] | 'fail'>>): StateRead[] {
  return ATTENTION_STATES.map((state) => {
    const v = by[state];
    return v === 'fail'
      ? { state, actions: null, error: new Error('SERVICE_UNAVAILABLE') }
      : { state, actions: v ?? [], error: null };
  });
}

describe('actions needing attention', () => {
  it('[AT-ATTN-01] covers exactly the non-final states, never a terminal one', () => {
    expect([...ATTENTION_STATES].sort()).toEqual(
      ['AWAITING_APPROVAL', 'CANCEL_REQUESTED', 'DISPATCHING', 'INTENT_COMMITTED', 'PROPOSED', 'READY', 'RESERVED', 'UNKNOWN', 'VALIDATED'].sort(),
    );
    for (const terminal of ['DENIED', 'SUCCEEDED', 'FAILED_NO_EFFECT', 'CANCELLED', 'RECONCILED']) {
      expect(isActionState(terminal)).toBe(true);
      expect(ATTENTION_STATES).not.toContain(terminal);
    }
    expect(GROUPS[0]!.states).toEqual(['UNKNOWN']);
    expect(isActionState('unknown')).toBe(false);
  });

  it('[AT-ATTN-02] lists oldest first, flags no-progress actions and marks a full page as truncated', () => {
    const views = groupViews(
      reads({
        UNKNOWN: [action('act-u2', 'UNKNOWN', 5), action('act-u1', 'UNKNOWN', 600)],
        DISPATCHING: [action('act-d1', 'DISPATCHING', 20)],
        INTENT_COMMITTED: [action('act-i1', 'INTENT_COMMITTED', 1)],
        AWAITING_APPROVAL: Array.from({ length: PAGE_LIMIT }, (_, i) => action(`act-a${i}`, 'AWAITING_APPROVAL', 2)),
      }),
      NOW,
    );
    const [unknown, inFlight, approval, preparing] = views;
    expect(unknown!.actions.map((a) => a['action_id'])).toEqual(['act-u1', 'act-u2']);
    expect(unknown!.stale).toBe(2); // every UNKNOWN needs a look
    expect(inFlight!.actions.map((a) => a['action_id'])).toEqual(['act-d1', 'act-i1']);
    expect(inFlight!.stale).toBe(1);
    expect(approval!.truncated).toBe(true);
    expect(approval!.stale).toBe(0);
    expect(preparing!.actions).toHaveLength(0);
    expect(views.every((v) => v.failed.length === 0)).toBe(true);
  });

  it('[AT-ATTN-03] a state that could not be read is reported, and an unreadable time counts as needing a look', () => {
    const [unknown, inFlight] = groupViews(
      reads({ UNKNOWN: 'fail', DISPATCHING: [{ ...action('act-d', 'DISPATCHING', 0), updated_at: 'garbage' }] }),
      NOW,
    );
    expect(unknown!.failed).toEqual(['UNKNOWN']);
    expect(unknown!.actions).toHaveLength(0);
    expect(inFlight!.stale).toBe(1);
  });

  it('[AT-ATTN-04] reads each non-final state on its own; one failure does not hide the rest', async () => {
    const calls = mockServer(
      Object.fromEntries(
        ATTENTION_STATES.map((s) => [
          `GET /console/v1/actions?state=${s}`,
          s === 'DISPATCHING'
            ? () => ({ status: 503, body: { error: 'SERVICE_UNAVAILABLE' } })
            : { actions: s === 'UNKNOWN' ? [action('act-u', 'UNKNOWN', 3)] : [] },
        ]),
      ),
    );
    const result = await readAttention();
    expect(calls.map((c) => c.path).sort()).toEqual(ATTENTION_STATES.map((s) => `/console/v1/actions?state=${s}`).sort());
    expect(calls.every((c) => c.method === 'GET')).toBe(true);
    expect(result.find((r) => r.state === 'UNKNOWN')!.actions).toHaveLength(1);
    expect(result.find((r) => r.state === 'DISPATCHING')!.actions).toBeNull();
  });

  it('[AT-ATTN-05] ages read plainly and a future time reads as just now', () => {
    expect(describeAge(undefined, NOW)).toBe('time unknown');
    expect(describeAge(NOW + 60_000, NOW)).toBe('just now');
    expect(describeAge(NOW - 59_000, NOW)).toBe('just now');
    expect(describeAge(NOW - 7 * 60_000, NOW)).toBe('7 min ago');
    expect(describeAge(NOW - 125 * 60_000, NOW)).toBe('2 h 5 min ago');
    expect(describeAge(NOW - (49 * 60 + 3) * 60_000, NOW)).toBe('2 d 1 h ago');
  });

  it('[AT-ATTN-06] a state filter is a linkable route; anything else is not a filter', () => {
    expect(parseRoute('#/actions?state=UNKNOWN')).toEqual({ view: 'actions', state: 'UNKNOWN' });
    expect(parseRoute('#/actions')).toEqual({ view: 'actions' });
    expect(parseRoute('#/actions/act-1')).toEqual({ view: 'action', id: 'act-1' });
    expect(parseRoute('#/actions?state=unknown')).toEqual({ view: 'approvals' });
    expect(parseRoute('#/actions?state=UNKNOWN&x=1')).toEqual({ view: 'approvals' });
  });
});
