import type { Json, JsonObject } from './http';
import { isObject } from './json';

/**
 * Plain-language readers for a task contract. They never throw and never drop a field: anything
 * they do not model is returned as "other" so the page can show it verbatim. They describe the
 * contract only; FuzeGate decides every action again when it is requested.
 */

/** Contract fields the readable scope view presents itself (everything else is shown as-is). */
export const MODELLED_CONTRACT_FIELDS: readonly string[] = [
  'schema_version',
  'task_id',
  'contract_version',
  'tenant_id',
  'initiating_principal',
  'workloads',
  'lineage',
  'environment',
  'objective',
  'allowed_operations',
  'prohibited_operations',
  'resources',
  'destinations',
  'ceilings',
  'approval_obligations',
  'validity',
  'completion_conditions',
  'provenance',
];

/** Top-level contract fields the readable view does not model, in the server's order. */
export function otherContractFields(contract: JsonObject): [string, Json][] {
  return Object.entries(contract).filter(([k]) => !MODELLED_CONTRACT_FIELDS.includes(k));
}

const CEILING_LABELS: Record<string, string> = {
  max_total_spend: 'Total spend',
  max_single_spend: 'Any one spend',
  max_effects: 'Effects',
  max_records: 'Records',
  max_recipients: 'Recipients',
  max_irreversible_effects: 'Irreversible effects',
  max_retries_per_action: 'Retries per action',
  max_duration_seconds: 'Duration',
};

/** A ceiling's plain label; an unknown ceiling keeps its wire name. */
export function ceilingLabel(key: string): string {
  return CEILING_LABELS[key] ?? key;
}

/** Whole seconds in the largest exact unit: 172800 → "2 d", 5400 → "90 min". */
export function formatSeconds(seconds: number): string {
  if (!Number.isSafeInteger(seconds) || seconds < 0) return String(seconds);
  if (seconds === 0) return '0 s';
  if (seconds % 86_400 === 0) return `${seconds / 86_400} d`;
  if (seconds % 3_600 === 0) return `${seconds / 3_600} h`;
  if (seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds} s`;
}

/** A positive span, rounded down: "under 1 min", "42 min", "5 h 3 min", "2 d 4 h". */
export function formatSpan(ms: number): string {
  const minutes = Math.floor(Math.max(0, ms) / 60_000);
  if (minutes < 1) return 'under 1 min';
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return minutes % 60 === 0 ? `${hours} h` : `${hours} h ${minutes % 60} min`;
  const days = Math.floor(hours / 24);
  return hours % 24 === 0 ? `${days} d` : `${days} d ${hours % 24} h`;
}

export type ValidityPhase = 'not-yet' | 'open' | 'ended' | 'unreadable';

export interface Validity {
  readonly phase: ValidityPhase;
  readonly notBefore?: string;
  readonly expiresAt?: string;
  /** "Starts in …", "… left" or "Ended … ago" on this computer's clock. */
  readonly text: string;
}

/** The validity window against this computer's clock; unreadable times are said so, never guessed. */
export function validityOf(contract: JsonObject, now: number): Validity {
  const v = contract['validity'];
  if (!isObject(v)) return { phase: 'unreadable', text: 'Validity window unreadable' };
  const from = typeof v['not_before'] === 'string' ? v['not_before'] : undefined;
  const to = typeof v['expires_at'] === 'string' ? v['expires_at'] : undefined;
  const start = from === undefined ? NaN : Date.parse(from);
  const end = to === undefined ? NaN : Date.parse(to);
  const times = { ...(from === undefined ? {} : { notBefore: from }), ...(to === undefined ? {} : { expiresAt: to }) };
  if (Number.isNaN(start) || Number.isNaN(end)) {
    return { phase: 'unreadable', ...times, text: 'Validity window unreadable' };
  }
  if (now < start) return { phase: 'not-yet', ...times, text: `Starts in ${formatSpan(start - now)}` };
  if (now >= end) return { phase: 'ended', ...times, text: `Ended ${formatSpan(now - end)} ago` };
  return { phase: 'open', ...times, text: `${formatSpan(end - now)} left` };
}

function stringList(contract: JsonObject, key: string): string[] {
  const v = contract[key];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

export interface ScopeHeadline {
  readonly operations: string[];
  readonly resources: string;
  readonly environment: string;
  /** The total spend ceiling as "200.00 USD", or null when the contract sets none. */
  readonly spend: string | null;
}

/** Money as "12.34 USD", or null when the value is not well-formed money. */
export function moneyText(v: Json | undefined): string | null {
  if (!isObject(v)) return null;
  const minor = v['minor_units'];
  const currency = v['currency'];
  if (typeof minor !== 'number' || !Number.isSafeInteger(minor) || minor < 0) return null;
  if (typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency)) return null;
  return `${Math.trunc(minor / 100)}.${String(minor % 100).padStart(2, '0')} ${currency}`;
}

/** The contract's scope in one line: operations, resources, environment and spend ceiling. */
export function scopeHeadline(contract: JsonObject): ScopeHeadline {
  const resources = Array.isArray(contract['resources']) ? contract['resources'] : [];
  const items = resources.filter(isObject);
  const kinds = [...new Set(items.map((r) => (typeof r['kind'] === 'string' ? r['kind'] : '?')))];
  const kind = kinds.length === 1 ? `${kinds[0] ?? '?'} ` : '';
  const exact = items.filter((r) => r['mode'] === 'EXACT').length;
  const other = resources.length - exact;
  let text: string;
  if (resources.length === 0) text = 'no listed resources';
  else if (other === 0) text = `${exact} exact ${kind}resource${exact === 1 ? '' : 's'}`;
  else if (exact === 0) text = `${other} ${kind}selector${other === 1 ? '' : 's'}`;
  else text = `${exact} exact and ${other} selector ${kind}resources`;
  const environment = typeof contract['environment'] === 'string' ? contract['environment'] : 'an unreadable environment';
  const ceilings = contract['ceilings'];
  return {
    operations: stringList(contract, 'allowed_operations'),
    resources: text,
    environment,
    spend: isObject(ceilings) ? moneyText(ceilings['max_total_spend']) : null,
  };
}
