import type { Json, JsonObject } from './http';

/**
 * The console's per-task budget observation (`fuzegate.console-task-budget.v1`): how much of a
 * task's cumulative ceilings its recorded effects use, observed from the side-effect ledger, which
 * moves together with the task's budget accounts. It is ADVISORY: it authorizes, blocks and
 * reserves nothing. The broker's reservation decides, and a company budget policy may set a lower
 * limit than the task ceiling. The shape is closed; anything unexpected is refused and shown as
 * "not available", never as headroom.
 */
export const BUDGET_SCHEMA = 'fuzegate.console-task-budget.v1';

export interface MoneyUse {
  readonly currency: string;
  readonly confirmedMinor: number;
  readonly heldMinor: number;
  readonly unknownMinor: number;
}

export interface TaskBudget {
  readonly observedAt: string;
  readonly contractVersion: number;
  readonly ceilings: JsonObject;
  readonly money: readonly MoneyUse[];
  readonly effects: { readonly confirmed: number; readonly held: number; readonly unknown: number; readonly released: number };
  readonly irreversible: { readonly confirmed: number; readonly held: number };
}

export class BudgetParseError extends Error {}

const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const CURRENCY = /^[A-Z]{3}$/;
const TOP = [
  'schema_version',
  'basis',
  'advisory_only',
  'contract_version',
  'ceilings',
  'observed_at',
  'money',
  'effects',
  'irreversible_effects',
];

function fail(reason: string): never {
  throw new BudgetParseError(reason);
}

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function exactKeys(o: JsonObject, keys: string[]): void {
  const present = Object.keys(o);
  for (const k of keys) if (!present.includes(k)) fail(`missing ${k}`);
  for (const k of present) if (!keys.includes(k)) fail(`unexpected ${k}`);
}

function count(o: JsonObject, name: string): number {
  const v = o[name];
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : fail(name);
}

function member(o: JsonObject, name: string): JsonObject {
  const v = o[name];
  return isObject(v) ? v : fail(name);
}

/** Strictly parses the observation; throws {@link BudgetParseError} on anything unexpected. */
export function parseTaskBudget(raw: Json | undefined): TaskBudget {
  if (!isObject(raw)) fail('not an object');
  exactKeys(raw, TOP);
  if (raw['schema_version'] !== BUDGET_SCHEMA) fail('schema_version');
  if (raw['basis'] !== 'SIDE_EFFECT_LEDGER') fail('basis');
  if (raw['advisory_only'] !== true) fail('advisory_only');
  const observedAt = raw['observed_at'];
  if (typeof observedAt !== 'string' || !TIMESTAMP.test(observedAt)) fail('observed_at');
  const money = raw['money'];
  if (!Array.isArray(money)) fail('money');
  const seen = new Set<string>();
  const parsedMoney = money.map((m) => {
    if (!isObject(m)) fail('money item');
    exactKeys(m, ['currency', 'confirmed_minor', 'held_minor', 'unknown_minor']);
    const currency = m['currency'];
    if (typeof currency !== 'string' || !CURRENCY.test(currency) || seen.has(currency)) fail('currency');
    seen.add(currency);
    const item: MoneyUse = {
      currency,
      confirmedMinor: count(m, 'confirmed_minor'),
      heldMinor: count(m, 'held_minor'),
      unknownMinor: count(m, 'unknown_minor'),
    };
    if (item.unknownMinor > item.heldMinor) fail('unknown_minor');
    return item;
  });
  const effects = member(raw, 'effects');
  exactKeys(effects, ['confirmed', 'held', 'unknown', 'released']);
  const irreversible = member(raw, 'irreversible_effects');
  exactKeys(irreversible, ['confirmed', 'held']);
  const parsed: TaskBudget = {
    observedAt,
    contractVersion: count(raw, 'contract_version'),
    ceilings: member(raw, 'ceilings'),
    money: parsedMoney,
    effects: {
      confirmed: count(effects, 'confirmed'),
      held: count(effects, 'held'),
      unknown: count(effects, 'unknown'),
      released: count(effects, 'released'),
    },
    irreversible: { confirmed: count(irreversible, 'confirmed'), held: count(irreversible, 'held') },
  };
  if (parsed.effects.unknown > parsed.effects.held) fail('effects.unknown');
  return parsed;
}

/** The observation, or null when it is absent or not recognised (never treated as headroom). */
export function readTaskBudget(raw: Json | undefined): TaskBudget | null {
  try {
    return parseTaskBudget(raw);
  } catch {
    return null;
  }
}

/** One ceiling and its use. Amounts are minor units for money, counts otherwise. */
export interface BudgetRow {
  readonly key: string;
  readonly label: string;
  /** The currency of a money row; undefined for counts. */
  readonly currency?: string;
  /** The task ceiling, or null when the contract sets none for this row. */
  readonly ceiling: number | null;
  readonly confirmed: number;
  readonly held: number;
  /** Held by effects whose outcome is UNKNOWN (a part of `held`). */
  readonly unknown: number;
  /** What is left under the ceiling after confirmed and held use; null without a ceiling. */
  readonly left: number | null;
  /** Use above the ceiling (a later contract version lowered it below what was already used). */
  readonly over: boolean;
}

function limitOf(ceilings: JsonObject, name: string): number | null {
  const v = ceilings[name];
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

function spendCeiling(ceilings: JsonObject): { minor: number; currency: string } | null {
  const v = ceilings['max_total_spend'];
  if (!isObject(v)) return null;
  const minor = v['minor_units'];
  const currency = v['currency'];
  if (typeof minor !== 'number' || !Number.isSafeInteger(minor) || minor < 0) return null;
  if (typeof currency !== 'string' || !CURRENCY.test(currency)) return null;
  return { minor, currency };
}

function row(
  key: string,
  label: string,
  ceiling: number | null,
  confirmed: number,
  held: number,
  unknown: number,
  currency?: string,
): BudgetRow {
  const used = confirmed + held;
  return {
    key,
    label,
    ...(currency === undefined ? {} : { currency }),
    ceiling,
    confirmed,
    held,
    unknown,
    left: ceiling === null ? null : Math.max(0, ceiling - used),
    over: ceiling !== null && used > ceiling,
  };
}

/**
 * The rows to show: money against the task's total spend ceiling (a task without one may not
 * spend, so its ceiling is zero), then durable and irreversible effects against their ceilings.
 * Money in a currency other than the ceiling's (which the broker refuses) is shown without one.
 */
export function budgetRows(budget: TaskBudget): BudgetRow[] {
  const rows: BudgetRow[] = [];
  const spend = spendCeiling(budget.ceilings);
  const currency = spend?.currency ?? budget.money[0]?.currency;
  if (currency !== undefined) {
    const use = budget.money.find((m) => m.currency === currency);
    rows.push(
      row(
        'money',
        'Money',
        spend === null ? 0 : spend.minor,
        use?.confirmedMinor ?? 0,
        use?.heldMinor ?? 0,
        use?.unknownMinor ?? 0,
        currency,
      ),
    );
  }
  for (const m of budget.money) {
    if (m.currency !== currency) {
      rows.push(row(`money-${m.currency}`, 'Money', null, m.confirmedMinor, m.heldMinor, m.unknownMinor, m.currency));
    }
  }
  rows.push(
    row(
      'effects',
      'Effects',
      limitOf(budget.ceilings, 'max_effects'),
      budget.effects.confirmed,
      budget.effects.held,
      budget.effects.unknown,
    ),
  );
  rows.push(
    row(
      'irreversible',
      'Irreversible effects',
      limitOf(budget.ceilings, 'max_irreversible_effects'),
      budget.irreversible.confirmed,
      budget.irreversible.held,
      0,
    ),
  );
  return rows;
}

export function formatMinor(minor: number, currency: string): string {
  return `${Math.trunc(minor / 100)}.${String(minor % 100).padStart(2, '0')} ${currency}`;
}

/** A row's amount in its own unit: money with its currency, counts as numbers. */
export function formatAmount(r: BudgetRow, amount: number): string {
  return r.currency === undefined ? String(amount) : formatMinor(amount, r.currency);
}

/** A refund that has not reserved budget yet, as its trusted preview describes it. */
export interface PendingRefund {
  readonly minor: number;
  readonly currency: string;
  /** Durable side effects: it uses one effect under the task's effect ceiling. */
  readonly durable: boolean;
  /** Durable and not reversible: it also uses one irreversible effect. */
  readonly irreversible: boolean;
}

/** What approving a refund would mean for the task's money and effect ceilings. */
export type RefundOutlook =
  | { readonly kind: 'fits'; readonly leftAfter: number; readonly ceiling: number; readonly currency: string }
  | {
      readonly kind: 'exceeds';
      readonly reason: 'MONEY' | 'EFFECTS' | 'IRREVERSIBLE';
      /** What is left, in the reason's own unit (minor units for money, a count otherwise). */
      readonly left: number;
      readonly held: number;
      readonly unknown: number;
      readonly currency: string;
    }
  | { readonly kind: 'currency'; readonly currency: string; readonly ceilingCurrency: string };

/**
 * The outlook of one refund that has not reserved budget yet (an open approval request): whether
 * it fits under what the task's confirmed and held effects leave, for money, effects and
 * irreversible effects. Held effects stay counted until they settle or are reconciled; an UNKNOWN
 * one may already have happened.
 */
export function refundOutlook(budget: TaskBudget, refund: PendingRefund): RefundOutlook {
  const rows = budgetRows(budget);
  const money = rows.find((r) => r.key === 'money');
  const currency = money?.currency;
  if (money === undefined || currency === undefined || money.left === null) {
    return { kind: 'exceeds', reason: 'MONEY', left: 0, held: 0, unknown: 0, currency: refund.currency };
  }
  if (currency !== refund.currency) {
    return { kind: 'currency', currency: refund.currency, ceilingCurrency: currency };
  }
  if (refund.minor > money.left) {
    return { kind: 'exceeds', reason: 'MONEY', left: money.left, held: money.held, unknown: money.unknown, currency };
  }
  const checks: [boolean, string, 'EFFECTS' | 'IRREVERSIBLE'][] = [
    [refund.durable, 'effects', 'EFFECTS'],
    [refund.irreversible, 'irreversible', 'IRREVERSIBLE'],
  ];
  for (const [applies, key, reason] of checks) {
    const r = rows.find((x) => x.key === key);
    if (applies && r !== undefined && r.left !== null && r.left < 1) {
      return { kind: 'exceeds', reason, left: r.left, held: r.held, unknown: r.unknown, currency };
    }
  }
  return { kind: 'fits', leftAfter: money.left - refund.minor, ceiling: money.ceiling ?? 0, currency };
}
