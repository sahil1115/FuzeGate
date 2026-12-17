import type { Json, JsonObject } from '../api/http';
import { isObject } from '../api/json';

/**
 * The action page's plain-language reading of an action's state. Every sentence restates
 * `docs/state-machine.md`; none adds a fact the server did not send. A state this console does not
 * know is shown as unreadable, never as safe.
 */

export type Tone = 'alarm' | 'denied' | 'waiting' | 'moving' | 'done' | 'stopped' | 'unreadable';

export interface Story {
  readonly title: string;
  readonly meaning: string;
  readonly tone: Tone;
  /** Terminal in the state machine: nothing will change this action again. */
  readonly final: boolean;
  /** What the state machine allows next, for a state that is not final. */
  readonly next?: string;
}

const STORIES: Readonly<Record<string, Story>> = {
  PROPOSED: {
    title: 'Proposed',
    meaning: 'The broker has the proposal and has not validated it yet. Nothing has been sent.',
    tone: 'moving',
    final: false,
    next: 'VALIDATED or DENIED',
  },
  VALIDATED: {
    title: 'Validated',
    meaning: 'The proposal passed validation. No budget is held and nothing has been sent.',
    tone: 'moving',
    final: false,
    next: 'AWAITING_APPROVAL, READY or DENIED',
  },
  DENIED: {
    title: 'Denied',
    meaning: 'A denial is final. Nothing was sent.',
    tone: 'denied',
    final: true,
  },
  AWAITING_APPROVAL: {
    title: 'Waiting for approval',
    meaning: 'Nothing has been sent. A human must approve this exact action first.',
    tone: 'waiting',
    final: false,
    next: 'an approval decision, then READY, DENIED or CANCELLED',
  },
  READY: {
    title: 'Ready to reserve',
    meaning: 'It may go ahead once budget is reserved. Nothing has been sent.',
    tone: 'moving',
    final: false,
    next: 'RESERVED, DENIED or CANCELLED',
  },
  RESERVED: {
    title: 'Budget reserved',
    meaning: 'Budget is held for it. Nothing has been sent.',
    tone: 'moving',
    final: false,
    next: 'INTENT_COMMITTED, DENIED or CANCELLED',
  },
  INTENT_COMMITTED: {
    title: 'Committed to send',
    meaning: 'The intent to send is durable, but no executor has claimed it, so nothing has been sent.',
    tone: 'moving',
    final: false,
    next: 'DISPATCHING or CANCELLED',
  },
  DISPATCHING: {
    title: 'Sending',
    meaning: 'An executor has claimed it and may already have sent it. Its budget stays held.',
    tone: 'moving',
    final: false,
    next: 'SUCCEEDED, FAILED_NO_EFFECT or UNKNOWN',
  },
  SUCCEEDED: {
    title: 'Succeeded',
    meaning: 'The effect happened and its budget is settled.',
    tone: 'done',
    final: true,
  },
  FAILED_NO_EFFECT: {
    title: 'Failed with no effect',
    meaning: 'It failed and no effect was established. Its budget hold is released.',
    tone: 'stopped',
    final: true,
  },
  UNKNOWN: {
    title: 'Outcome unknown',
    meaning: 'The effect may or may not have happened. Its budget stays held and it is never resent.',
    tone: 'alarm',
    final: false,
    next: 'RECONCILED, by the reconciler only, on authoritative evidence',
  },
  CANCEL_REQUESTED: {
    title: 'Cancel requested',
    meaning: 'A cancel was asked for while it was being sent. It can still succeed or end UNKNOWN.',
    tone: 'waiting',
    final: false,
    next: 'CANCELLED, SUCCEEDED, FAILED_NO_EFFECT or UNKNOWN',
  },
  CANCELLED: {
    title: 'Cancelled',
    meaning: 'It was cancelled before any effect was established. Its budget hold is released.',
    tone: 'stopped',
    final: true,
  },
  RECONCILED: {
    title: 'Reconciled',
    meaning: 'The reconciler established the outcome from authoritative evidence.',
    tone: 'done',
    final: true,
  },
};

export function storyOf(state: string): Story {
  return (
    STORIES[state] ?? {
      title: 'Unrecognised state',
      meaning: 'This console does not know this state. Treat the outcome as unknown.',
      tone: 'unreadable',
      final: false,
    }
  );
}

export interface Step {
  readonly state: string;
  /** The recorded time, or undefined for a start with no time. */
  readonly at?: string | undefined;
  readonly actor?: string | undefined;
  readonly reason?: string | undefined;
  /** The recorded from-state when it is not the previous step (a gap in the history). */
  readonly from?: string | undefined;
  /** Fields of the transition this view does not model, shown as they are. */
  readonly extra: JsonObject;
}

const MODELLED_STEP = ['seq', 'from_state', 'to_state', 'actor', 'reason_code', 'occurred_at'];

function text(o: JsonObject, k: string): string | undefined {
  const v = o[k];
  return typeof v === 'string' ? v : typeof v === 'number' ? String(v) : undefined;
}

/**
 * The durable transitions as a row of steps: the first from-state, then every to-state. Returns
 * null when the history is not a list of readable transitions, so the caller shows it verbatim.
 */
export function stepsOf(timeline: Json | undefined, createdAt: string | undefined): Step[] | null {
  if (!Array.isArray(timeline)) return null;
  const rows = timeline.filter(isObject);
  if (rows.length !== timeline.length || rows.some((r) => text(r, 'to_state') === undefined)) return null;
  const steps: Step[] = [];
  const first = rows[0];
  const start = first === undefined ? undefined : text(first, 'from_state');
  if (start !== undefined) steps.push({ state: start, at: createdAt, extra: {} });
  for (const r of rows) {
    const previous = steps.at(-1)?.state;
    const from = text(r, 'from_state');
    const extra = Object.fromEntries(Object.entries(r).filter(([k]) => !MODELLED_STEP.includes(k)));
    steps.push({
      state: text(r, 'to_state') ?? '',
      at: text(r, 'occurred_at'),
      actor: text(r, 'actor'),
      reason: text(r, 'reason_code'),
      from: from !== undefined && previous !== undefined && from !== previous ? from : undefined,
      extra,
    });
  }
  return steps;
}

const ISO = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?Z$/;

/** "14:41:15" from a UTC timestamp, with its date when it differs from `day`; else the raw text. */
export function clockOf(at: string, day: string | undefined): string {
  const m = ISO.exec(at);
  if (m?.[1] === undefined || m[2] === undefined) return at;
  return m[1] === day ? m[2] : `${m[1]} ${m[2]}`;
}

/** The UTC date shared by every step, if they all have one. */
export function sharedDay(steps: readonly Step[]): string | undefined {
  const days = new Set(steps.map((s) => (s.at === undefined ? undefined : ISO.exec(s.at)?.[1])));
  if (days.size !== 1) return undefined;
  const [d] = [...days];
  return d;
}
