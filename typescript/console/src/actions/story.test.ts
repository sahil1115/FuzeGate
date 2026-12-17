import { describe, expect, it } from 'vitest';
import { ACTION_STATES } from './attention';
import { clockOf, sharedDay, stepsOf, storyOf } from './story';

const TERMINAL = ['DENIED', 'SUCCEEDED', 'FAILED_NO_EFFECT', 'CANCELLED', 'RECONCILED'];

describe('action story', () => {
  it('[AT-UI-09] every state reads as the state machine says; an unknown state is never safe', () => {
    for (const s of ACTION_STATES) {
      const story = storyOf(s);
      expect(story.tone, s).not.toBe('unreadable');
      expect(story.final, s).toBe(TERMINAL.includes(s));
      // A state that is not final always says what may follow; a final one says nothing follows.
      expect(story.next === undefined, s).toBe(story.final);
    }
    expect(storyOf('UNKNOWN')).toMatchObject({ tone: 'alarm', final: false });
    expect(storyOf('UNKNOWN').next).toMatch(/^RECONCILED, by the reconciler only/);
    expect(storyOf('UNKNOWN').meaning).toContain('never resent');
    for (const s of ['PROPOSED', 'VALIDATED', 'AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED']) {
      expect(storyOf(s).meaning, s).toMatch(/nothing has been sent/i);
    }
    expect(storyOf('DISPATCHING').meaning).toContain('may already have sent it');
    expect(storyOf('SOMETHING_NEW')).toMatchObject({ tone: 'unreadable', final: false });
    expect(storyOf('SOMETHING_NEW').meaning).toContain('Treat the outcome as unknown');
  });

  it('[AT-UI-09] transitions become steps; gaps and extra fields are kept; a bad history is refused', () => {
    const steps = stepsOf(
      [
        { seq: 1, from_state: 'PROPOSED', to_state: 'VALIDATED', actor: 'BROKER', reason_code: 'OK', occurred_at: '2026-12-17T10:00:01.000Z' },
        { seq: 2, from_state: 'READY', to_state: 'RESERVED', actor: 'BROKER', reason_code: 'R', occurred_at: '2026-12-17T10:00:02.000Z', note: 'kept' },
      ],
      '2026-12-17T10:00:00.000Z',
    );
    expect(steps?.map((s) => s.state)).toEqual(['PROPOSED', 'VALIDATED', 'RESERVED']);
    expect(steps?.[0]?.at).toBe('2026-12-17T10:00:00.000Z');
    expect(steps?.[1]?.from).toBeUndefined();
    expect(steps?.[2]?.from).toBe('READY');
    expect(steps?.[2]?.extra).toEqual({ note: 'kept' });
    expect(stepsOf([], undefined)).toEqual([]);
    expect(stepsOf('nope', undefined)).toBeNull();
    expect(stepsOf([{ seq: 1 }], undefined)).toBeNull();
    expect(stepsOf([{ to_state: 'X' }, 'text'], undefined)).toBeNull();
    if (steps === null) throw new Error('steps');
    expect(sharedDay(steps)).toBe('2026-12-17');
    expect(clockOf('2026-12-17T14:41:15.318Z', '2026-12-17')).toBe('14:41:15');
    expect(clockOf('2026-12-18T00:00:01Z', '2026-12-17')).toBe('2026-12-18 00:00:01');
    expect(clockOf('yesterday', '2026-12-17')).toBe('yesterday');
    expect(sharedDay([...steps, { state: 'X', at: '2026-12-18T00:00:00.000Z', extra: {} }])).toBeUndefined();
  });
});
