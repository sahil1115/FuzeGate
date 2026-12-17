import { consoleApi } from '../api/console';
import type { JsonObject } from '../api/http';
import { objects } from '../api/json';

/**
 * Tenant-wide "needs attention" view over actions that have not reached a final state. The console
 * list shows only the 50 most recently updated actions, so an UNKNOWN outcome from earlier in the
 * day can fall off it; this view asks the server for every non-final state separately.
 *
 * It is an observation, not authority: it changes nothing, and an empty view is claimed only when
 * every state was actually read.
 */

/** Every action state the server accepts as a filter (`ConsoleReads.ACTION_STATES`). */
export const ACTION_STATES = [
  'PROPOSED',
  'VALIDATED',
  'DENIED',
  'AWAITING_APPROVAL',
  'READY',
  'RESERVED',
  'INTENT_COMMITTED',
  'DISPATCHING',
  'SUCCEEDED',
  'FAILED_NO_EFFECT',
  'UNKNOWN',
  'CANCEL_REQUESTED',
  'CANCELLED',
  'RECONCILED',
] as const;

export type ActionState = (typeof ACTION_STATES)[number];

export function isActionState(value: string): value is ActionState {
  return (ACTION_STATES as readonly string[]).includes(value);
}

/** The server returns at most this many actions per state (`ConsoleController.actions`). */
export const PAGE_LIMIT = 50;

export interface Group {
  readonly id: 'unknown' | 'in-flight' | 'approval' | 'preparing';
  readonly title: string;
  readonly explanation: string;
  readonly states: readonly ActionState[];
  /** An action in this group with no update for longer than this is flagged; null = always. */
  readonly staleAfterMs: number | null;
}

const MINUTE = 60_000;

/** Non-final states only (state-machine.md: DENIED, SUCCEEDED, FAILED_NO_EFFECT, CANCELLED, RECONCILED are terminal). */
export const GROUPS: readonly Group[] = [
  {
    id: 'unknown',
    title: 'Outcome unknown',
    explanation:
      'The effect may or may not have happened. Each keeps its full budget hold until the reconciler establishes the outcome from the provider; it is never resent.',
    states: ['UNKNOWN'],
    staleAfterMs: null,
  },
  {
    id: 'in-flight',
    title: 'In flight',
    explanation:
      'Intent committed, being sent, or a cancel was requested during sending. These normally finish within seconds.',
    states: ['INTENT_COMMITTED', 'DISPATCHING', 'CANCEL_REQUESTED'],
    staleAfterMs: 5 * MINUTE,
  },
  {
    id: 'approval',
    title: 'Waiting for approval',
    explanation: 'Nothing has been sent. A human must approve the exact action first.',
    states: ['AWAITING_APPROVAL'],
    // The default approval request lifetime (ControlApiConfiguration approvalTtl).
    staleAfterMs: 15 * MINUTE,
  },
  {
    id: 'preparing',
    title: 'Being prepared',
    explanation: 'Proposed, validated, ready or reserved, before any intent is committed.',
    states: ['PROPOSED', 'VALIDATED', 'READY', 'RESERVED'],
    staleAfterMs: 15 * MINUTE,
  },
];

export const ATTENTION_STATES: readonly ActionState[] = GROUPS.flatMap((g) => g.states);

export interface StateRead {
  readonly state: ActionState;
  readonly actions: readonly JsonObject[] | null;
  readonly error: unknown;
}

/** Reads every non-final state; one failed state never hides the others. */
export async function readAttention(): Promise<StateRead[]> {
  return Promise.all(
    ATTENTION_STATES.map(async (state): Promise<StateRead> => {
      try {
        return { state, actions: objects(await consoleApi.actions(state), 'actions'), error: null };
      } catch (error) {
        return { state, actions: null, error };
      }
    }),
  );
}

export function updatedAt(action: JsonObject): number | undefined {
  const raw = action['updated_at'];
  if (typeof raw !== 'string') return undefined;
  const at = Date.parse(raw);
  return Number.isNaN(at) ? undefined : at;
}

/** "4 min ago", "2 h 5 min ago", "3 d 1 h ago"; future times (clock skew) read as "just now". */
export function describeAge(at: number | undefined, now: number): string {
  if (at === undefined) return 'time unknown';
  const minutes = Math.floor((now - at) / MINUTE);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ${minutes % 60} min ago`;
  return `${Math.floor(hours / 24)} d ${hours % 24} h ago`;
}

export function isStale(group: Group, action: JsonObject, now: number): boolean {
  if (group.staleAfterMs === null) return true;
  const at = updatedAt(action);
  // An unreadable time is treated as needing a look, never as fine.
  return at === undefined || now - at > group.staleAfterMs;
}

export interface GroupView {
  readonly group: Group;
  /** Oldest first: the longest-waiting action is the first to look at. */
  readonly actions: readonly JsonObject[];
  readonly stale: number;
  /** A state in this group returned a full page, so there may be more than shown. */
  readonly truncated: boolean;
  /** States in this group that could not be read. */
  readonly failed: readonly ActionState[];
}

export function groupViews(reads: readonly StateRead[], now: number): GroupView[] {
  return GROUPS.map((group) => {
    const mine = reads.filter((r) => group.states.includes(r.state));
    const actions = mine
      .flatMap((r) => r.actions ?? [])
      .slice()
      .sort((a, b) => (updatedAt(a) ?? -Infinity) - (updatedAt(b) ?? -Infinity));
    return {
      group,
      actions,
      stale: actions.filter((a) => isStale(group, a, now)).length,
      truncated: mine.some((r) => (r.actions?.length ?? 0) >= PAGE_LIMIT),
      failed: mine.filter((r) => r.actions === null).map((r) => r.state),
    };
  });
}
