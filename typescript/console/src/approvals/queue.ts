import { useCallback, useEffect, useRef, useState } from 'react';
import { consoleApi } from '../api/console';
import type { JsonObject } from '../api/http';
import { money, obj, objects, str } from '../api/json';

/**
 * The approver's queue, worked from the server's own pending list. Everything here is advisory
 * triage: who has voted, how long a request has left and which request to open next. None of it
 * decides anything. The server re-checks role, MFA, quorum, expiry and freshness on every vote, and
 * every approval stays one exact action with its own typed confirmation (there is no bulk approve).
 */

/** How often the inbox refreshes itself, and only while someone is using the console. */
export const REFRESH_MS = 20_000;
/** A pending request with less than this left is flagged as expiring soon. */
export const SOON_MS = 3 * 60_000;

export type Urgency = 'expired' | 'soon' | 'ok' | 'unknown';

/** One line naming the exact action, from the trusted preview only (never agent text). */
export function actionSummary(preview: JsonObject): string {
  const operation = str(preview, 'operation');
  if (operation === 'refund.create') {
    const target = obj(preview, 'target');
    return `Refund ${money(obj(preview, 'amount'))} on order ${str(target, 'order_id')} (customer ${str(target, 'customer_id')})`;
  }
  if (operation === 'customer.reply') {
    const target = obj(preview, 'target');
    return `Reply to ticket ${str(target, 'ticket_id')} with template ${str(preview, 'template_id')}`;
  }
  return operation;
}

/** The summary, or undefined when the preview does not have the expected shape. */
export function safeSummary(preview: JsonObject): string | undefined {
  try {
    return actionSummary(preview);
  } catch {
    return undefined;
  }
}

export function votedBy(approval: JsonObject, principal: string | null): boolean {
  if (principal === null) return false;
  try {
    return objects(approval, 'votes').some((v) => v['approver_id'] === principal);
  } catch {
    return false;
  }
}

export function voteCount(approval: JsonObject): number {
  try {
    return objects(approval, 'votes').length;
  } catch {
    return 0;
  }
}

/** Milliseconds left on this computer's clock, or undefined when the expiry is unreadable. */
export function remainingMs(approval: JsonObject, now: number): number | undefined {
  const raw = approval['expires_at'];
  if (typeof raw !== 'string') return undefined;
  const at = Date.parse(raw);
  return Number.isNaN(at) ? undefined : at - now;
}

export function urgency(remaining: number | undefined): Urgency {
  if (remaining === undefined) return 'unknown';
  if (remaining <= 0) return 'expired';
  return remaining < SOON_MS ? 'soon' : 'ok';
}

export function describeRemaining(remaining: number | undefined): string {
  if (remaining === undefined) return 'expiry unknown';
  if (remaining <= 0) return 'expired';
  const minutes = Math.floor(remaining / 60_000);
  if (minutes < 1) return 'under 1 min left';
  if (minutes < 60) return `${minutes} min left`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min left`;
}

/** Pending, not yet voted on by this approver, and not expired on this computer's clock. */
export function waitingFor(approval: JsonObject, principal: string | null, now: number): boolean {
  if (approval['status'] !== 'PENDING') return false;
  if (votedBy(approval, principal)) return false;
  return urgency(remainingMs(approval, now)) !== 'expired';
}

/** The request to review next: the server's order (oldest first), skipping the current one. */
export function nextWaiting(
  approvals: readonly JsonObject[],
  principal: string | null,
  now: number,
  exclude?: string,
): JsonObject | undefined {
  return approvals.find(
    (a) => a['approval_id'] !== exclude && waitingFor(a, principal, now),
  );
}

/** The current time, re-read on an interval so countdowns move without any network call. */
export function useNow(intervalMs = 15_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => {
      setNow(Date.now());
    }, intervalMs);
    return () => {
      clearInterval(timer);
    };
  }, [intervalMs]);
  return now;
}

export interface QueueState {
  /** The last list the server sent; kept when a later refresh fails. */
  readonly approvals: readonly JsonObject[] | null;
  /** The last refresh's failure, cleared by the next success. */
  readonly error: unknown;
  /** When the list was last received (this computer's clock). */
  readonly updatedAt: number | null;
  /** True while background refresh is paused because nobody has used the console. */
  readonly paused: boolean;
  /** Request ids in the first list received; anything not in it arrived later. */
  readonly baseline: ReadonlySet<string> | null;
}

const ACTIVITY = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'focusin'] as const;

/**
 * The pending queue, refreshed in the background every `intervalMs`, but only while the tab is
 * visible and only if someone has used the console since the previous refresh. Every console
 * request resets the session's idle timer, so an unattended console must not keep itself signed
 * in: a refresh is earned by human activity, which bounds the idle-timeout extension to one
 * interval. A failed refresh keeps the last good list on screen and reports the failure beside it.
 */
export function useApprovalQueue(intervalMs = REFRESH_MS): [QueueState, () => void] {
  const [state, setState] = useState<QueueState>({
    approvals: null,
    error: null,
    updatedAt: null,
    paused: false,
    baseline: null,
  });
  const mounted = useRef(true);
  const inFlight = useRef(false);
  const active = useRef(false);
  const lastRefresh = useRef(0);

  const refresh = useCallback(() => {
    if (inFlight.current) return;
    inFlight.current = true;
    active.current = false;
    lastRefresh.current = Date.now();
    consoleApi
      .approvals()
      .then(
        (doc) => {
          const approvals = objects(doc, 'approvals');
          if (mounted.current) {
            setState((s) => ({
              approvals,
              error: null,
              updatedAt: Date.now(),
              paused: false,
              baseline:
                s.baseline ??
                new Set(approvals.map((a) => (typeof a['approval_id'] === 'string' ? a['approval_id'] : ''))),
            }));
          }
        },
        (error: unknown) => {
          if (mounted.current) setState((s) => ({ ...s, error }));
        },
      )
      .catch((error: unknown) => {
        // A malformed list: report it and keep the last good one.
        if (mounted.current) setState((s) => ({ ...s, error }));
      })
      .finally(() => {
        inFlight.current = false;
      });
  }, []);

  useEffect(() => {
    mounted.current = true;
    refresh();
    const onActivity = () => {
      // Hiding the tab is not use of the console.
      if (document.hidden) return;
      active.current = true;
      setState((s) => (s.paused ? { ...s, paused: false } : s));
      // Coming back after a pause: catch up at once instead of waiting a full interval.
      if (Date.now() - lastRefresh.current >= intervalMs) refresh();
    };
    const tick = () => {
      if (document.hidden) return;
      if (active.current) {
        refresh();
      } else {
        setState((s) => (s.paused ? s : { ...s, paused: true }));
      }
    };
    const timer = setInterval(tick, intervalMs);
    for (const kind of ACTIVITY) window.addEventListener(kind, onActivity, { passive: true });
    document.addEventListener('visibilitychange', onActivity);
    return () => {
      mounted.current = false;
      clearInterval(timer);
      for (const kind of ACTIVITY) window.removeEventListener(kind, onActivity);
      document.removeEventListener('visibilitychange', onActivity);
    };
  }, [refresh, intervalMs]);

  return [state, refresh];
}
