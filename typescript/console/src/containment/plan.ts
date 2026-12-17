/**
 * What each containment operation does, in plain words, restated from ADR-0016. This is shown
 * beside the form before anything is sent. It never says containment is complete or safe: only the
 * supervisor's answer reports what it confirmed.
 */

export type Operation = 'kill' | 'report' | 'state' | 'recover';

export interface OperationInfo {
  readonly label: string;
  readonly summary: string;
  readonly writes: boolean;
}

export const OPERATIONS: readonly (readonly [Operation, OperationInfo])[] = [
  ['kill', { label: 'Kill', summary: 'Stop agent actions for a whole tenant or one run.', writes: true }],
  ['recover', { label: 'Recovery', summary: 'Lift a tenant kill at the generation you reviewed.', writes: true }],
  ['state', { label: 'Kill state', summary: "Read a tenant's current kill state.", writes: false }],
  ['report', { label: 'Kill report', summary: 'Read what a kill did, by its kill id.', writes: false }],
];

export interface Plan {
  readonly writes: boolean;
  /** "Whole tenant", "One run" or "Tenant" for a write; undefined for a read. */
  readonly scopeKind?: string;
  /** The scope the operator must retype, or undefined when the identifier is still empty. */
  readonly scope?: string;
  readonly effects: readonly string[];
}

const KILL_COMMON = [
  'Approvals not yet behind a fenced dispatch are invalidated, actions still awaiting approval are cancelled and unclaimed grants are revoked.',
  'Where a workload actuator is configured, matching agent workloads are cut off from the network and stopped.',
  'A request already past its last pre-send check cannot be recalled. It is reported as in flight at the cut, never hidden.',
  'UNKNOWN outcomes stay held and reported. Nothing is resent and nothing that happened is undone.',
];

export function planOf(op: Operation, input: { tenant: string; run: string; rotate: boolean }): Plan {
  const tenant = input.tenant.trim();
  const run = input.run.trim();
  if (op === 'kill') {
    const whole = run === '';
    const lead = whole
      ? 'The supervisor latches the kill first, then halts the tenant at its next kill generation. A second kill of a halted tenant changes nothing.'
      : 'The supervisor latches the kill first, then revokes the run. That is final: more work needs a new run.';
    return {
      writes: true,
      scopeKind: whole ? 'Whole tenant' : 'One run',
      ...(whole ? (tenant === '' ? {} : { scope: `TENANT:${tenant}` }) : { scope: `RUN:${run}` }),
      effects: [
        lead,
        ...KILL_COMMON,
        ...(input.rotate
          ? ['The executor, the only holder, rotates the provider credentials. The supervisor never sees a key.']
          : []),
      ],
    };
  }
  if (op === 'recover') {
    return {
      writes: true,
      scopeKind: 'Tenant',
      ...(tenant === '' ? {} : { scope: `TENANT:${tenant}` }),
      effects: [
        'Needs an operator allowed to recover this tenant, the kill generation you reviewed and a recorded revocation for the kill.',
        'Moves the kill generation once more, so nothing bound before the kill is ever current again.',
        'Lifts the network cut on any remaining workloads. Stopped workloads stay stopped: resuming needs new runs from trusted infrastructure.',
      ],
    };
  }
  return {
    writes: false,
    effects: [
      'Read-only: it changes nothing.',
      'It still needs a single-use operator token minted for exactly this request.',
    ],
  };
}
