import { describe, expect, it } from 'vitest';
import type { JsonObject } from './http';
import { budgetRows, parseTaskBudget, readTaskBudget, refundOutlook, type PendingRefund } from './taskBudget';
import { taskBudget } from '../test/fixtures';

const REFUND: PendingRefund = { minor: 2500, currency: 'USD', durable: true, irreversible: true };

function rowsOf(doc: JsonObject) {
  return budgetRows(parseTaskBudget(doc));
}

describe('task budget observation', () => {
  it('[AT-BUDGET-04] only the closed v1 shape is read; anything else is "not available", never headroom', () => {
    expect(parseTaskBudget(taskBudget()).money).toEqual([
      { currency: 'USD', confirmedMinor: 1000, heldMinor: 0, unknownMinor: 0 },
    ]);
    const bad: JsonObject[] = [
      { ...taskBudget(), schema_version: 'fuzegate.console-task-budget.v2' },
      { ...taskBudget(), basis: 'GUESS' },
      { ...taskBudget(), advisory_only: false },
      { ...taskBudget(), extra: 1 },
      { ...taskBudget(), observed_at: 'yesterday' },
      taskBudget({ money: [{ currency: 'USD', confirmed_minor: -1, held_minor: 0, unknown_minor: 0 }] }),
      taskBudget({ money: [{ currency: 'USD', confirmed_minor: 1.5, held_minor: 0, unknown_minor: 0 }] }),
      taskBudget({ money: [{ currency: 'USD', confirmed_minor: 0, held_minor: 100, unknown_minor: 200 }] }),
      taskBudget({
        money: [
          { currency: 'USD', confirmed_minor: 0, held_minor: 0, unknown_minor: 0 },
          { currency: 'USD', confirmed_minor: 0, held_minor: 0, unknown_minor: 0 },
        ],
      }),
      taskBudget({ effects: [0, 1, 2, 0] }),
    ];
    for (const doc of bad) {
      expect(() => parseTaskBudget(doc)).toThrow();
      expect(readTaskBudget(doc)).toBeNull();
    }
    const missing = taskBudget();
    delete missing['effects'];
    expect(readTaskBudget(missing)).toBeNull();
    expect(readTaskBudget(undefined)).toBeNull();
    expect(readTaskBudget('lots left')).toBeNull();
  });

  it('[AT-BUDGET-05] held and UNKNOWN effects count against the limit; a lowered ceiling shows as over', () => {
    const rows = rowsOf(
      taskBudget({
        money: [{ currency: 'USD', confirmed_minor: 1500, held_minor: 3000, unknown_minor: 3000 }],
        effects: [1, 2, 2, 0],
        irreversible: [1, 0],
      }),
    );
    const money = rows.find((r) => r.key === 'money');
    expect(money).toMatchObject({ ceiling: 5000, confirmed: 1500, held: 3000, unknown: 3000, left: 500, over: false });
    expect(rows.find((r) => r.key === 'effects')).toMatchObject({ ceiling: 3, left: 0, over: false });
    expect(rows.find((r) => r.key === 'irreversible')).toMatchObject({ ceiling: 2, left: 1 });

    const lowered = rowsOf(
      taskBudget({
        ceilings: { max_total_spend: { minor_units: 1000, currency: 'USD' }, max_effects: 1, max_irreversible_effects: 1 },
        money: [{ currency: 'USD', confirmed_minor: 2000, held_minor: 0, unknown_minor: 0 }],
        effects: [2, 0, 0, 0],
      }),
    );
    expect(lowered.find((r) => r.key === 'money')).toMatchObject({ left: 0, over: true });
    expect(lowered.find((r) => r.key === 'effects')).toMatchObject({ left: 0, over: true });

    // Released (reconciled no-effect) effects are not counted at all.
    expect(rowsOf(taskBudget({ effects: [0, 0, 0, 4] })).find((r) => r.key === 'effects')).toMatchObject({ left: 3 });

    // A task without a total spend ceiling may not spend: its money limit is zero.
    const noSpend = rowsOf(taskBudget({ ceilings: { max_effects: 3 }, money: [] }));
    expect(noSpend.find((r) => r.key === 'money')).toBeUndefined();
    const noSpendUsed = rowsOf(
      taskBudget({ ceilings: { max_effects: 3 }, money: [{ currency: 'USD', confirmed_minor: 10, held_minor: 0, unknown_minor: 0 }] }),
    );
    expect(noSpendUsed.find((r) => r.key === 'money')).toMatchObject({ ceiling: 0, left: 0, over: true });
    // A ceiling the contract does not set is shown as none, never as unlimited headroom.
    expect(rowsOf(taskBudget({ ceilings: {} })).find((r) => r.key === 'effects')).toMatchObject({ ceiling: null, left: null });
  });

  it('[AT-BUDGET-06] a pending refund fits only under what confirmed and held use leave', () => {
    const fits = refundOutlook(parseTaskBudget(taskBudget()), REFUND);
    expect(fits).toEqual({ kind: 'fits', leftAfter: 1500, ceiling: 5000, currency: 'USD' });
    // Exactly the remainder fits; one minor unit more does not.
    expect(refundOutlook(parseTaskBudget(taskBudget()), { ...REFUND, minor: 4000 })).toMatchObject({ kind: 'fits', leftAfter: 0 });

    const held = parseTaskBudget(
      taskBudget({ money: [{ currency: 'USD', confirmed_minor: 1000, held_minor: 2000, unknown_minor: 2000 }], effects: [1, 1, 1, 0] }),
    );
    expect(refundOutlook(held, REFUND)).toEqual({
      kind: 'exceeds',
      reason: 'MONEY',
      left: 2000,
      held: 2000,
      unknown: 2000,
      currency: 'USD',
    });
    expect(refundOutlook(parseTaskBudget(taskBudget({ effects: [3, 0, 0, 0] })), REFUND)).toMatchObject({
      kind: 'exceeds',
      reason: 'EFFECTS',
    });
    const irreversibleSpent = parseTaskBudget(taskBudget({ irreversible: [2, 0] }));
    expect(refundOutlook(irreversibleSpent, REFUND)).toMatchObject({ kind: 'exceeds', reason: 'IRREVERSIBLE', left: 0 });
    expect(refundOutlook(irreversibleSpent, { ...REFUND, irreversible: false })).toMatchObject({ kind: 'fits' });
    expect(refundOutlook(parseTaskBudget(taskBudget()), { ...REFUND, currency: 'EUR' })).toEqual({
      kind: 'currency',
      currency: 'EUR',
      ceilingCurrency: 'USD',
    });
    expect(refundOutlook(parseTaskBudget(taskBudget({ ceilings: { max_effects: 3 }, money: [] })), REFUND)).toMatchObject({
      kind: 'exceeds',
      reason: 'MONEY',
      left: 0,
    });
  });
});
