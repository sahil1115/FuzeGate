import { bearerRequest, type JsonObject } from './http';

/**
 * Requests to the supervisor's independent admin route (Phase 11, ADR-0016). The console holds no
 * signing key: the operator mints a single-use token bound to the exact method, path and body with
 * the emergency CLI and pastes it for one request. The console only prepares the exact bytes and
 * shows them; the supervisor verifies everything. If this console is down, the CLI still works.
 */

const ID = /^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const REASON = /^[A-Z][A-Z0-9_]{1,63}$/;

export interface PreparedRequest {
  readonly method: 'GET' | 'POST';
  readonly path: string;
  readonly body: string;
  /** Scope the operator must retype, when the request has one. */
  readonly scope?: string;
}

/** Why a request cannot be prepared, as a message for the operator. */
export class PrepareError extends Error {}

function id(value: string, name: string): string {
  if (!ID.test(value)) {
    throw new PrepareError(`${name} must be an identifier (letters, digits, . _ -).`);
  }
  return value;
}

function reason(value: string): string {
  if (!REASON.test(value)) {
    throw new PrepareError('Reason code must be UPPER_SNAKE_CASE, 2 to 64 characters.');
  }
  return value;
}

/** Deterministic JSON: keys sorted, no whitespace; exactly the bytes the token must bind. */
export function canonical(value: Record<string, string | number | boolean>): string {
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${JSON.stringify(value[k])}`).join(',')}}`;
}

export function prepareKill(input: {
  tenant: string;
  run: string;
  reasonCode: string;
  rotateCredentials: boolean;
  confirmScope: string;
}): PreparedRequest {
  const tenant = id(input.tenant.trim(), 'Tenant');
  const run = input.run.trim();
  const scope = run === '' ? `TENANT:${tenant}` : `RUN:${id(run, 'Run')}`;
  if (input.confirmScope !== scope) {
    throw new PrepareError(`Type the scope exactly as ${scope} to confirm it.`);
  }
  const body: Record<string, string | boolean> = {
    tenant_id: tenant,
    reason_code: reason(input.reasonCode.trim()),
    confirm_scope: scope,
  };
  if (run !== '') body['run_id'] = run;
  if (input.rotateCredentials) body['rotate_credentials'] = true;
  return { method: 'POST', path: '/v1/admin/kills', body: canonical(body), scope };
}

export function prepareRecovery(input: {
  tenant: string;
  expectedGeneration: string;
  reasonCode: string;
  confirmScope: string;
}): PreparedRequest {
  const tenant = id(input.tenant.trim(), 'Tenant');
  const scope = `TENANT:${tenant}`;
  if (!/^[0-9]{1,15}$/.test(input.expectedGeneration.trim())) {
    throw new PrepareError('Expected kill generation must be a whole number.');
  }
  if (input.confirmScope !== scope) {
    throw new PrepareError(`Type the scope exactly as ${scope} to confirm it.`);
  }
  return {
    method: 'POST',
    path: '/v1/admin/recoveries',
    body: canonical({
      tenant_id: tenant,
      expected_generation: Number(input.expectedGeneration.trim()),
      reason_code: reason(input.reasonCode.trim()),
      confirm_scope: scope,
    }),
    scope,
  };
}

export function prepareReport(killId: string): PreparedRequest {
  return { method: 'GET', path: `/v1/admin/kills/${id(killId.trim(), 'Kill id')}`, body: '' };
}

export function prepareKillState(tenant: string): PreparedRequest {
  return {
    method: 'GET',
    path: `/v1/admin/tenants/${id(tenant.trim(), 'Tenant')}/kill-state`,
    body: '',
  };
}

/** SHA-256 of the exact body bytes, hex, for the operator to check against the CLI. */
export async function bodyDigest(body: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(body));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Sends a prepared request with a token minted for exactly it. */
export function sendPrepared(request: PreparedRequest, operatorToken: string): Promise<JsonObject> {
  const token = operatorToken.trim();
  if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) {
    return Promise.reject(new PrepareError('The operator token is not a compact signed token.'));
  }
  return bearerRequest(request.method, request.path, token, request.body);
}
