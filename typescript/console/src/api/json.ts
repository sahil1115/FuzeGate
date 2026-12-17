import { ApiError, type Json, type JsonObject } from './http';

/**
 * Strict readers over server JSON. A missing or mistyped required field is a malformed response,
 * shown as an error, never silently rendered as something else.
 */

function malformed(): never {
  throw new ApiError(0, 'MALFORMED_RESPONSE');
}

export function isObject(value: Json | undefined): value is JsonObject {
  return value !== null && value !== undefined && typeof value === 'object' && !Array.isArray(value);
}

export function obj(o: JsonObject, key: string): JsonObject {
  const v = o[key];
  return isObject(v) ? v : malformed();
}

export function optObj(o: JsonObject, key: string): JsonObject | undefined {
  const v = o[key];
  if (v === undefined) return undefined;
  return isObject(v) ? v : malformed();
}

export function str(o: JsonObject, key: string): string {
  const v = o[key];
  return typeof v === 'string' ? v : malformed();
}

export function optStr(o: JsonObject, key: string): string | undefined {
  const v = o[key];
  if (v === undefined) return undefined;
  return typeof v === 'string' ? v : malformed();
}

export function num(o: JsonObject, key: string): number {
  const v = o[key];
  return typeof v === 'number' && Number.isFinite(v) ? v : malformed();
}

export function optNum(o: JsonObject, key: string): number | undefined {
  const v = o[key];
  if (v === undefined) return undefined;
  return typeof v === 'number' && Number.isFinite(v) ? v : malformed();
}

export function bool(o: JsonObject, key: string): boolean {
  const v = o[key];
  return typeof v === 'boolean' ? v : malformed();
}

export function arr(o: JsonObject, key: string): Json[] {
  const v = o[key];
  return Array.isArray(v) ? v : malformed();
}

export function objects(o: JsonObject, key: string): JsonObject[] {
  return arr(o, key).map((item) => (isObject(item) ? item : malformed()));
}

export function strings(o: JsonObject, key: string): string[] {
  return arr(o, key).map((item) => (typeof item === 'string' ? item : malformed()));
}

/** Money as the server sends it: integer minor units and an ISO currency; never a float. */
export function money(o: JsonObject): string {
  const minor = num(o, 'minor_units');
  const currency = str(o, 'currency');
  if (!Number.isSafeInteger(minor) || minor < 0 || !/^[A-Z]{3}$/.test(currency)) {
    malformed();
  }
  const whole = Math.trunc(minor / 100);
  const cents = String(minor % 100).padStart(2, '0');
  return `${whole}.${cents} ${currency}`;
}
