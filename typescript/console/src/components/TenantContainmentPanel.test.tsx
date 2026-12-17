import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ContainmentParseError, parseTenantContainment } from '../api/containment';
import type { JsonObject } from '../api/http';
import { mockServer } from '../test/server';
import { REFRESH_MS, TenantContainmentPanel } from './TenantContainmentPanel';

const PATH = 'GET /console/v1/tenant-containment';
const T0 = Date.parse('2026-10-05T08:00:00.000Z');

function answer(over: Partial<Record<string, string | boolean>> = {}): JsonObject {
  return {
    schema_version: 'fuzegate.console-tenant-containment.v1',
    tenant_id: 'tenant-acme',
    observed_at: '2026-10-05T08:00:00.000Z',
    kill_state: 'LIVE',
    lease_current_at_generation: true,
    restore_fence_blocks_actions: false,
    containment_permits_actions: true,
    scope: 'TENANT_CONTAINMENT_ONLY',
    ...over,
  };
}

afterEach(() => {
  vi.useRealTimers();
  Reflect.deleteProperty(document, 'visibilityState');
});

describe('tenant containment panel', () => {
  it('[AT-CTS-16] says permits, with the scope line and the observation time, in an accessible status', async () => {
    mockServer({ [PATH]: answer() });
    render(<TenantContainmentPanel now={() => T0 + 2_000} />);
    const status = await screen.findByText(/Tenant containment permits actions/);
    expect(status.closest('[role="status"]')).not.toBeNull();
    const panel = screen.getByRole('region', { name: 'Tenant containment' });
    expect(panel).toHaveTextContent('Observed at 2026-10-05T08:00:00.000Z (2 s ago)');
    expect(panel).toHaveTextContent('Workload and run authority, task scope, policy, budgets and approvals are still checked independently for every action');
    expect(panel).not.toHaveTextContent(/authorized|safe|ready/i);
  });

  it('[AT-CTS-17] says prevents, with the reasons, for a halted tenant, a stale lease and a fence', async () => {
    mockServer({
      [PATH]: answer({ kill_state: 'HALTED', lease_current_at_generation: false, restore_fence_blocks_actions: true, containment_permits_actions: false }),
    });
    render(<TenantContainmentPanel now={() => T0} />);
    expect(await screen.findByText(/Tenant containment prevents actions/)).toBeInTheDocument();
    const why = screen.getByRole('list', { name: 'Why containment prevents actions' });
    expect(why).toHaveTextContent('halted by an operator kill');
    expect(why).toHaveTextContent('A restore fence is up');
  });

  it('[AT-CTS-18] an error removes the earlier state and shows none; 403 stops without state', async () => {
    let status = 200;
    const calls = mockServer({
      [PATH]: () => (status === 200 ? { status, body: answer() } : { status, body: { error: 'CONTAINMENT_UNAVAILABLE' } }),
    });
    const user = userEvent.setup();
    render(<TenantContainmentPanel now={() => T0} />);
    expect(await screen.findByText(/permits actions/)).toBeInTheDocument();
    status = 503;
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText(/state unavailable/)).toBeInTheDocument();
    expect(screen.queryByText(/permits actions|prevents actions/)).toBeNull();
    status = 403;
    await user.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(await screen.findByText(/not available to your role/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
    expect(calls).toHaveLength(3);
  });

  it('[AT-CTS-19] marks stale observations, refreshes only while visible and one at a time, and ignores late answers after unmount', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    let clock = T0;
    const calls = mockServer({ [PATH]: answer() });
    const { unmount } = render(<TenantContainmentPanel now={() => clock} />);
    expect(await screen.findByText(/permits actions/)).toBeInTheDocument();
    clock = T0 + 61_000;
    act(() => {
      vi.advanceTimersByTime(5_000);
    });
    expect(screen.getByText(/stale: a historical observation/)).toBeInTheDocument();
    // Visible: one refresh per interval.
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });
    act(() => {
      vi.advanceTimersByTime(REFRESH_MS);
    });
    await waitFor(() => {
      expect(calls).toHaveLength(2);
    });
    // Hidden: no refresh.
    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });
    act(() => {
      vi.advanceTimersByTime(REFRESH_MS * 3);
    });
    expect(calls).toHaveLength(2);
    // A request still on its way when the panel goes (sign-out, navigation) changes nothing.
    let release: (r: Response) => void = () => undefined;
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>((resolve) => { release = resolve; })));
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });
    act(() => {
      vi.advanceTimersByTime(REFRESH_MS);
    });
    act(() => {
      vi.advanceTimersByTime(REFRESH_MS); // still in flight: no second request
    });
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
    release(new Response(JSON.stringify(answer({ kill_state: 'HALTED', lease_current_at_generation: false, containment_permits_actions: false })), { status: 200, headers: { 'Content-Type': 'application/json' } }));
    await Promise.resolve();
    expect(screen.queryByText(/prevents actions/)).toBeNull();
    expect(window.localStorage.length + window.sessionStorage.length).toBe(0);
  });

  it('[AT-CTS-22] the parser refuses unknown members, bad types, enums, timestamps and contradictions', () => {
    expect(parseTenantContainment(answer()).containmentPermitsActions).toBe(true);
    const bad: JsonObject[] = [
      { ...answer(), extra: 'x' },
      (() => { const a = answer(); delete a['scope']; return a; })(),
      answer({ kill_state: 'PAUSED' }),
      answer({ observed_at: 'yesterday' }),
      { ...answer(), lease_current_at_generation: 'true' },
      answer({ containment_permits_actions: false }),
      answer({ kill_state: 'HALTED', containment_permits_actions: false }),
      answer({ restore_fence_blocks_actions: true }),
      answer({ schema_version: 'fuzegate.console-tenant-containment.v2' }),
    ];
    for (const body of bad) {
      expect(() => parseTenantContainment(body)).toThrow(ContainmentParseError);
    }
  });
});
