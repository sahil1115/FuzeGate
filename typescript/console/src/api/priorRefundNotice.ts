import type { Json, JsonObject } from './http';

/**
 * LUW-P1 (design luw-p1-unresolved-refund-notice-design.md §3, §16): the ADVISORY notice on a
 * console approval read of other refund actions of the session tenant, for the same destination and
 * the same order or payment, that have not reached a final outcome. It is outside the digest-bound
 * preview and authorizes, blocks or deduplicates nothing. The shape is closed; anything unexpected
 * is refused and shown as "could not check", never as "none".
 */
export const NOTICE_SCHEMA = 'fuzegate.console-prior-refund-notice.v1';
export const NOTICE_LIMIT = 10;

export interface NoticeItem {
  readonly actionId: string;
  readonly actionState: string;
  readonly reservationState?: string;
  readonly effectStatus?: string;
  readonly amount: { readonly minorUnits: number; readonly currency: string };
  readonly createdAt: string;
  readonly sameTask: boolean;
  readonly matchedOn: readonly string[];
}

export type PriorRefundNotice =
  | { readonly status: 'AVAILABLE'; readonly observedAt: string; readonly truncated: boolean; readonly items: readonly NoticeItem[] }
  | { readonly status: 'UNAVAILABLE' | 'NOT_AUTHORIZED' | 'NOT_APPLICABLE' };

export class NoticeParseError extends Error {}

const ID = /^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const ACTION_STATES = [
  'PROPOSED', 'VALIDATED', 'DENIED', 'AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED',
  'DISPATCHING', 'SUCCEEDED', 'FAILED_NO_EFFECT', 'UNKNOWN', 'CANCEL_REQUESTED', 'CANCELLED', 'RECONCILED',
];
const RESERVATION_STATES = ['HELD', 'HELD_UNKNOWN', 'SETTLED', 'RELEASED'];
const EFFECT_STATUSES = ['RESERVED', 'UNKNOWN', 'CONFIRMED', 'NONE'];
const MATCHES = ['ORDER,PAYMENT', 'ORDER', 'PAYMENT'];
const ITEM_REQUIRED = ['action_id', 'action_state', 'amount', 'created_at', 'matched_on', 'same_task'];
const ITEM_OPTIONAL = ['effect_status', 'reservation_state'];

function fail(reason: string): never {
  throw new NoticeParseError(reason);
}

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function exactKeys(o: JsonObject, required: string[], optional: string[] = []): void {
  const keys = Object.keys(o);
  for (const k of required) if (!keys.includes(k)) fail(`missing ${k}`);
  for (const k of keys) if (!required.includes(k) && !optional.includes(k)) fail(`unexpected ${k}`);
}

function text(o: JsonObject, name: string): string {
  const v = o[name];
  return typeof v === 'string' ? v : fail(name);
}

function item(v: Json): NoticeItem {
  if (!isObject(v)) fail('item');
  exactKeys(v, ITEM_REQUIRED, ITEM_OPTIONAL);
  const actionId = text(v, 'action_id');
  if (!ID.test(actionId)) fail('action_id');
  const actionState = text(v, 'action_state');
  if (!ACTION_STATES.includes(actionState)) fail('action_state');
  const reservationState = v['reservation_state'] === undefined ? undefined : text(v, 'reservation_state');
  if (reservationState !== undefined && !RESERVATION_STATES.includes(reservationState)) fail('reservation_state');
  const effectStatus = v['effect_status'] === undefined ? undefined : text(v, 'effect_status');
  if (effectStatus !== undefined && !EFFECT_STATUSES.includes(effectStatus)) fail('effect_status');
  const amount = v['amount'];
  if (!isObject(amount)) fail('amount');
  exactKeys(amount, ['currency', 'minor_units']);
  const minor = amount['minor_units'];
  if (typeof minor !== 'number' || !Number.isSafeInteger(minor) || minor <= 0) fail('minor_units');
  const currency = text(amount, 'currency');
  if (!/^[A-Z]{3}$/.test(currency)) fail('currency');
  const createdAt = text(v, 'created_at');
  if (!TIMESTAMP.test(createdAt)) fail('created_at');
  const sameTask = v['same_task'];
  if (typeof sameTask !== 'boolean') fail('same_task');
  const raw = v['matched_on'];
  if (!Array.isArray(raw)) fail('matched_on');
  const matched = raw.map((m) => (typeof m === 'string' ? m : fail('matched_on')));
  if (!MATCHES.includes(matched.join(','))) fail('matched_on');
  return {
    actionId,
    actionState,
    ...(reservationState === undefined ? {} : { reservationState }),
    ...(effectStatus === undefined ? {} : { effectStatus }),
    amount: { minorUnits: minor, currency },
    createdAt,
    sameTask,
    matchedOn: matched,
  };
}

/** Strictly parses the notice; throws {@link NoticeParseError} on anything unexpected. */
export function parsePriorRefundNotice(body: Json | undefined): PriorRefundNotice {
  if (!isObject(body)) fail('not an object');
  if (body['schema_version'] !== NOTICE_SCHEMA) fail('schema_version');
  const status = body['status'];
  if (status === 'UNAVAILABLE' || status === 'NOT_AUTHORIZED' || status === 'NOT_APPLICABLE') {
    exactKeys(body, ['schema_version', 'status']);
    return { status };
  }
  if (status !== 'AVAILABLE') fail('status');
  exactKeys(body, ['items', 'observed_at', 'schema_version', 'status', 'truncated']);
  const observedAt = text(body, 'observed_at');
  if (!TIMESTAMP.test(observedAt)) fail('observed_at');
  const truncated = body['truncated'];
  if (typeof truncated !== 'boolean') fail('truncated');
  const raw = body['items'];
  if (!Array.isArray(raw) || raw.length > NOTICE_LIMIT) fail('items');
  const items = raw.map(item);
  if (new Set(items.map((i) => i.actionId)).size !== items.length) fail('duplicate items');
  return { status: 'AVAILABLE', observedAt, truncated, items };
}
