import { type ReactNode, useCallback, useEffect, useRef, useState } from 'react';
import { consoleApi } from '../api/console';
import { observationAgeMs, parseTenantContainment, STALE_AFTER_MS, type TenantContainment } from '../api/containment';
import { ApiError } from '../api/http';

/** Automatic refresh while the page is visible (CTS-D5). */
export const REFRESH_MS = 30_000;
const AGE_TICK_MS = 5_000;

type View =
  | { readonly kind: 'loading' }
  | { readonly kind: 'observed'; readonly value: TenantContainment; readonly receivedAtMs: number }
  | { readonly kind: 'unavailable' }
  | { readonly kind: 'forbidden' }
  | { readonly kind: 'ended' };

const SCOPE =
  'This is tenant containment only. Workload and run authority, task scope, policy, budgets and approvals are still checked independently for every action.';

function reasons(v: TenantContainment): string[] {
  const out: string[] = [];
  if (v.killState === 'HALTED') out.push('The tenant is halted by an operator kill.');
  if (v.killState === 'NO_RECORD') out.push('No containment record exists for this tenant.');
  if (v.killState === 'LIVE' && !v.leaseCurrentAtGeneration) {
    out.push("No kill lease is current at the tenant's present generation.");
  }
  if (v.restoreFenceBlocksActions) out.push('A restore fence is up.');
  return out;
}

/**
 * Read-only tenant-containment panel (CTS-D1..D6). It never grants anything and never says
 * "authorized", "safe" or "ready". One request at a time; automatic refresh only while the page is
 * visible; it stops on 401/403; it clears its state on any error and on unmount (sign-out or
 * navigation). A late answer from an earlier request never repopulates cleared state. No browser
 * storage is used.
 */
export function TenantContainmentPanel({ now = Date.now }: { now?: () => number }) {
  const [view, setView] = useState<View>({ kind: 'loading' });
  const [, setTick] = useState(0);
  const generation = useRef(0);
  const inFlight = useRef(false);
  const stopped = useRef(false);
  const alive = useRef(true);

  const load = useCallback(() => {
    if (!alive.current || stopped.current || inFlight.current) return;
    inFlight.current = true;
    const mine = ++generation.current;
    consoleApi.tenantContainment().then(
      (body) => {
        if (!alive.current || mine !== generation.current) return;
        try {
          setView({ kind: 'observed', value: parseTenantContainment(body), receivedAtMs: now() });
        } catch {
          setView({ kind: 'unavailable' });
        }
      },
      (err: unknown) => {
        if (!alive.current || mine !== generation.current) return;
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          stopped.current = true;
          setView({ kind: err.status === 403 ? 'forbidden' : 'ended' });
        } else {
          setView({ kind: 'unavailable' });
        }
      },
    ).finally(() => {
      if (mine === generation.current) inFlight.current = false;
    });
  }, [now]);

  useEffect(() => {
    alive.current = true;
    load();
    const refresh = setInterval(() => {
      if (document.visibilityState === 'visible') load();
    }, REFRESH_MS);
    const age = setInterval(() => {
      setTick((t) => t + 1);
    }, AGE_TICK_MS);
    const onVisible = () => {
      if (document.visibilityState === 'visible') load();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      alive.current = false;
      generation.current += 1; // invalidates any answer still on its way
      inFlight.current = false;
      clearInterval(refresh);
      clearInterval(age);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [load]);

  let content: ReactNode;
  if (view.kind === 'loading') {
    content = <p role="status">Checking tenant containment…</p>;
  } else if (view.kind === 'forbidden') {
    content = <p role="status">Tenant containment is not available to your role.</p>;
  } else if (view.kind === 'ended') {
    content = <p role="status">Your session has ended; tenant containment is not shown.</p>;
  } else if (view.kind === 'unavailable') {
    content = <p role="status">Tenant containment state unavailable. No state is shown.</p>;
  } else {
    const v = view.value;
    const ageMs = observationAgeMs(v, view.receivedAtMs, now());
    const stale = ageMs > STALE_AFTER_MS;
    const why = reasons(v);
    content = (
      <>
        <p role="status" aria-live="polite">
          <strong>
            Tenant containment {v.containmentPermitsActions ? 'permits' : 'prevents'} actions
          </strong>
          {stale ? ' (stale: a historical observation)' : ''}
        </p>
        {why.length > 0 ? (
          <ul aria-label="Why containment prevents actions">
            {why.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        ) : null}
        <p className="note">
          Observed at {v.observedAt} ({Math.round(ageMs / 1000)} s ago
          {stale ? '; stale' : ''}).
        </p>
      </>
    );
  }
  return (
    <section className="panel" aria-label="Tenant containment">
      <h2>Tenant containment</h2>
      {content}
      <p className="note">{SCOPE}</p>
      {view.kind === 'observed' || view.kind === 'unavailable' ? (
        <button
          type="button"
          onClick={() => {
            load();
          }}
        >
          Refresh
        </button>
      ) : null}
    </section>
  );
}
