import type { JsonObject } from './http';

/**
 * The console tenant-containment summary (CTS-D1..D6, ADR-0019 note): ONE observation of the
 * session tenant's containment by the Java gateway. It reports tenant containment only, never
 * authority to act: workload and run authority, task scope, policy, budgets and approvals are
 * checked again for every action. The shape is closed; anything unexpected or contradictory is
 * refused rather than shown.
 */
export type KillState = 'LIVE' | 'HALTED' | 'NO_RECORD';

export interface TenantContainment {
  readonly tenantId: string;
  readonly observedAt: string;
  readonly observedAtMs: number;
  readonly killState: KillState;
  readonly leaseCurrentAtGeneration: boolean;
  readonly restoreFenceBlocksActions: boolean;
  readonly containmentPermitsActions: boolean;
}

export const CONTAINMENT_SCHEMA = 'fuzegate.console-tenant-containment.v1';
export const STALE_AFTER_MS = 60_000;

const MEMBERS = [
  'containment_permits_actions',
  'kill_state',
  'lease_current_at_generation',
  'observed_at',
  'restore_fence_blocks_actions',
  'schema_version',
  'scope',
  'tenant_id',
];
const ID = /^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const KILL_STATES: readonly KillState[] = ['LIVE', 'HALTED', 'NO_RECORD'];

export class ContainmentParseError extends Error {}

function fail(reason: string): never {
  throw new ContainmentParseError(reason);
}

function bool(body: JsonObject, name: string): boolean {
  const v = body[name];
  return typeof v === 'boolean' ? v : fail(`${name} is not a boolean`);
}

/** Strictly parses one answer: exact members, valid enums, types and timestamp, no contradiction. */
export function parseTenantContainment(body: JsonObject): TenantContainment {
  const keys = Object.keys(body).sort();
  if (keys.length !== MEMBERS.length || keys.some((k, i) => k !== MEMBERS[i])) {
    fail('unexpected members');
  }
  if (body['schema_version'] !== CONTAINMENT_SCHEMA) fail('schema_version');
  if (body['scope'] !== 'TENANT_CONTAINMENT_ONLY') fail('scope');
  const tenant = body['tenant_id'];
  if (typeof tenant !== 'string' || !ID.test(tenant)) fail('tenant_id');
  const observedAt = body['observed_at'];
  if (typeof observedAt !== 'string' || !TIMESTAMP.test(observedAt)) fail('observed_at');
  const observedAtMs = Date.parse(observedAt);
  if (!Number.isFinite(observedAtMs)) fail('observed_at');
  const killState = body['kill_state'];
  if (typeof killState !== 'string' || !(KILL_STATES as readonly string[]).includes(killState)) {
    fail('kill_state');
  }
  const lease = bool(body, 'lease_current_at_generation');
  const fence = bool(body, 'restore_fence_blocks_actions');
  const permits = bool(body, 'containment_permits_actions');
  // The executor's lease predicate requires LIVE; and permits must be exactly the conjunction.
  if (lease && killState !== 'LIVE') fail('a current lease without a LIVE tenant');
  if (permits !== (killState === 'LIVE' && lease && !fence)) fail('contradictory permits');
  return {
    tenantId: tenant,
    observedAt,
    observedAtMs,
    killState: killState as KillState,
    leaseCurrentAtGeneration: lease,
    restoreFenceBlocksActions: fence,
    containmentPermitsActions: permits,
  };
}

/**
 * Age of an observation, conservatively: the larger of the time since it was received and the time
 * since the server says it was observed. A server clock ahead of the browser cannot keep it fresh:
 * the time since receipt still grows. A server clock behind only makes it stale sooner.
 */
export function observationAgeMs(observation: TenantContainment, receivedAtMs: number, nowMs: number): number {
  return Math.max(0, nowMs - receivedAtMs, nowMs - observation.observedAtMs);
}
