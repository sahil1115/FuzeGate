import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { JsonObject } from '../api/http';
import { REFUND_PREVIEW, REPLY_PREVIEW } from '../test/fixtures';
import { mockServer } from '../test/server';
import {
  actionSummary,
  describeRemaining,
  nextWaiting,
  REFRESH_MS,
  safeSummary,
  SOON_MS,
  urgency,
  useApprovalQueue,
  votedBy,
  waitingFor,
} from './queue';

const NOW = Date.parse('2026-12-17T10:00:00.000Z');

function item(id: string, minutesLeft: number, voters: string[] = [], preview: JsonObject = REFUND_PREVIEW): JsonObject {
  return {
    approval_id: id,
    status: 'PENDING',
    created_at: '2026-12-17T09:50:00.000Z',
    expires_at: new Date(NOW + minutesLeft * 60_000).toISOString(),
    approvals_required: 2,
    votes: voters.map((v) => ({ approver_id: v, decision: 'APPROVE' })),
    trusted_preview: preview,
    trusted_preview_digest: 'sha256:' + '9'.repeat(64),
  };
}

describe('approval queue triage', () => {
  it('[AT-QUEUE-01] names the exact action from the trusted preview only', () => {
    expect(actionSummary(REFUND_PREVIEW)).toBe('Refund 25.00 USD on order order-A-1 (customer cust-A)');
    expect(actionSummary(REPLY_PREVIEW)).toBe('Reply to ticket ticket-A-7 with template refund_confirmation.v1');
    expect(actionSummary({ operation: 'support.read' })).toBe('support.read');
    // A preview without the expected shape gives no summary instead of a wrong one.
    expect(safeSummary({ operation: 'refund.create', amount: { minor_units: -1, currency: 'USD' } })).toBeUndefined();
    expect(safeSummary({})).toBeUndefined();
  });

  it('[AT-QUEUE-02] time left and urgency come from the expiry; unreadable expiry is unknown, never "ok"', () => {
    expect(describeRemaining(undefined)).toBe('expiry unknown');
    expect(describeRemaining(0)).toBe('expired');
    expect(describeRemaining(-5)).toBe('expired');
    expect(describeRemaining(59_999)).toBe('under 1 min left');
    expect(describeRemaining(14 * 60_000 + 59_000)).toBe('14 min left');
    expect(describeRemaining(125 * 60_000)).toBe('2 h 5 min left');
    expect(urgency(undefined)).toBe('unknown');
    expect(urgency(0)).toBe('expired');
    expect(urgency(SOON_MS - 1)).toBe('soon');
    expect(urgency(SOON_MS)).toBe('ok');
    expect(waitingFor({ ...item('apr-x', 5), expires_at: 'not-a-time' }, 'user-alice', NOW)).toBe(true);
  });

  it('[AT-QUEUE-03] the next request skips the current one, ones I voted on, expired and non-pending ones', () => {
    const queue = [
      item('apr-1', 10),
      item('apr-2', 10, ['user-alice']),
      item('apr-3', -1),
      { ...item('apr-4', 10), status: 'APPROVED' },
      item('apr-5', 12, ['user-bob']),
    ];
    expect(votedBy(queue[1]!, 'user-alice')).toBe(true);
    expect(votedBy(queue[1]!, null)).toBe(false);
    expect(nextWaiting(queue, 'user-alice', NOW)?.['approval_id']).toBe('apr-1');
    expect(nextWaiting(queue, 'user-alice', NOW, 'apr-1')?.['approval_id']).toBe('apr-5');
    expect(nextWaiting(queue, 'user-bob', NOW, 'apr-1')?.['approval_id']).toBe('apr-2');
    expect(nextWaiting([queue[2]!, queue[3]!], 'user-alice', NOW)).toBeUndefined();
  });
});

describe('approval queue refresh', () => {
  beforeEach(() => {
    vi.useFakeTimers({ now: NOW, toFake: ['setInterval', 'clearInterval', 'setTimeout', 'clearTimeout', 'Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  const settle = async () => {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
  };

  it('[AT-QUEUE-04] refreshes only after human activity, so an unattended console does not keep its session alive', async () => {
    const calls = mockServer({ 'GET /console/v1/approvals': { approvals: [item('apr-1', 10)] } });
    const { result } = renderHook(() => useApprovalQueue());
    await settle();
    expect(calls).toHaveLength(1);
    expect(result.current[0].approvals).toHaveLength(1);

    // Nobody touches the console: no request, and the pause is reported.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(REFRESH_MS * 5);
    });
    expect(calls).toHaveLength(1);
    expect(result.current[0].paused).toBe(true);

    // The approver comes back: one catch-up refresh at once, and the pause ends.
    await act(async () => {
      window.dispatchEvent(new Event('pointermove'));
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(calls).toHaveLength(2);
    expect(result.current[0].paused).toBe(false);

    // Activity within an interval earns exactly one more refresh at the next tick.
    await act(async () => {
      window.dispatchEvent(new Event('keydown'));
      await vi.advanceTimersByTimeAsync(REFRESH_MS);
    });
    expect(calls).toHaveLength(3);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(REFRESH_MS * 3);
    });
    expect(calls).toHaveLength(3);
    expect(calls.every((c) => c.method === 'GET')).toBe(true);
  });

  it('[AT-QUEUE-05] a hidden tab never refreshes, and hiding it is not activity', async () => {
    const calls = mockServer({ 'GET /console/v1/approvals': { approvals: [] } });
    renderHook(() => useApprovalQueue());
    await settle();
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      window.dispatchEvent(new Event('pointermove'));
      await vi.advanceTimersByTimeAsync(REFRESH_MS * 3);
    });
    expect(calls).toHaveLength(1);
    hidden.mockReturnValue(false);
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(calls).toHaveLength(2);
    hidden.mockRestore();
  });

  it('[AT-QUEUE-06] a failed refresh keeps the last good list and reports the failure; the next success clears it', async () => {
    let fail = false;
    mockServer({
      'GET /console/v1/approvals': () =>
        fail ? { status: 503, body: { error: 'SERVICE_UNAVAILABLE' } } : { status: 200, body: { approvals: [item('apr-1', 10)] } },
    });
    const { result } = renderHook(() => useApprovalQueue());
    await settle();
    fail = true;
    await act(async () => {
      result.current[1]();
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(result.current[0].approvals).toHaveLength(1);
    expect(result.current[0].error).not.toBeNull();
    fail = false;
    await act(async () => {
      result.current[1]();
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(result.current[0].error).toBeNull();
  });

  it('[AT-QUEUE-07] a malformed list is an error, never a partly shown list', async () => {
    mockServer({ 'GET /console/v1/approvals': { approvals: [42] } });
    const { result } = renderHook(() => useApprovalQueue());
    await settle();
    expect(result.current[0].approvals).toBeNull();
    expect(result.current[0].error).not.toBeNull();
  });
});
