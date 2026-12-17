import { describe, expect, it } from 'vitest';
import type { JsonObject } from './http';
import { ceilingLabel, formatSeconds, formatSpan, otherContractFields, scopeHeadline, validityOf } from './taskScope';

const H = 3_600_000;
const validity = { not_before: '2026-12-01T00:00:00Z', expires_at: '2026-12-03T00:00:00Z' };

describe('task scope readers', () => {
  it('[AT-UI-06] durations and spans are exact or rounded down, never rounded up', () => {
    expect(formatSeconds(172_800)).toBe('2 d');
    expect(formatSeconds(5_400)).toBe('90 min');
    expect(formatSeconds(7_200)).toBe('2 h');
    expect(formatSeconds(61)).toBe('61 s');
    expect(formatSpan(59_999)).toBe('under 1 min');
    expect(formatSpan(47 * H + 59 * 60_000 + 59_999)).toBe('47 h 59 min');
    expect(formatSpan(50 * H)).toBe('2 d 2 h');
  });

  it('[AT-UI-06] the validity window is read against the clock, and an unreadable one is said so', () => {
    const c = { validity } as JsonObject;
    const start = Date.parse(validity.not_before);
    expect(validityOf(c, start - H).phase).toBe('not-yet');
    expect(validityOf(c, start + H)).toMatchObject({ phase: 'open', text: '47 h left' });
    expect(validityOf(c, start + 48 * H)).toMatchObject({ phase: 'ended', text: 'Ended under 1 min ago' });
    expect(validityOf({ validity: { not_before: 'soon', expires_at: validity.expires_at } }, start).phase).toBe('unreadable');
    expect(validityOf({}, start).phase).toBe('unreadable');
  });

  it('[AT-UI-06] the one-line scope counts exact resources and selectors separately', () => {
    const c: JsonObject = {
      allowed_operations: ['refund.create'],
      environment: 'PRODUCTION',
      resources: [
        { kind: 'ORDER', mode: 'EXACT', resource_id: 'o-1' },
        { kind: 'ORDER', mode: 'SELECTOR', selector: { field: 'CUSTOMER_ID', values: ['c'], membership: 'CURRENT', max_members: 9 } },
      ],
      ceilings: { max_total_spend: { minor_units: 1050, currency: 'EUR' } },
    };
    expect(scopeHeadline(c)).toEqual({
      operations: ['refund.create'],
      resources: '1 exact and 1 selector ORDER resources',
      environment: 'PRODUCTION',
      spend: '10.50 EUR',
    });
    expect(scopeHeadline({ resources: [{ kind: 'ORDER', mode: 'SELECTOR' }] }).resources).toBe('1 ORDER selector');
    expect(scopeHeadline({ ceilings: { max_total_spend: { minor_units: 1.5, currency: 'USD' } } }).spend).toBeNull();
  });

  it('[AT-UI-06] fields the readable view does not model are returned, and unknown ceilings keep their name', () => {
    expect(otherContractFields({ task_id: 't', environment: 'SANDBOX', future_field: 1 })).toEqual([['future_field', 1]]);
    expect(ceilingLabel('max_effects')).toBe('Effects');
    expect(ceilingLabel('max_new_thing')).toBe('max_new_thing');
  });
});
