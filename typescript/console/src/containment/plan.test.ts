import { describe, expect, it } from 'vitest';
import { OPERATIONS, planOf } from './plan';

const ALL = (p: ReturnType<typeof planOf>) => p.effects.join(' ');

describe('containment plan', () => {
  it('[AT-UI-12] each operation states its scope and consequences, and never claims containment is complete', () => {
    const tenant = planOf('kill', { tenant: ' tenant-acme ', run: '', rotate: false });
    expect(tenant).toMatchObject({ writes: true, scopeKind: 'Whole tenant', scope: 'TENANT:tenant-acme' });
    expect(tenant.effects[0]).toContain('halts the tenant at its next kill generation');
    expect(ALL(tenant)).toContain('cannot be recalled');
    expect(ALL(tenant)).toContain('UNKNOWN outcomes stay held');
    expect(ALL(tenant)).not.toContain('rotates');

    const run = planOf('kill', { tenant: 'tenant-acme', run: 'run-0001', rotate: true });
    expect(run).toMatchObject({ scopeKind: 'One run', scope: 'RUN:run-0001' });
    expect(run.effects[0]).toContain('That is final: more work needs a new run.');
    expect(ALL(run)).toContain('The supervisor never sees a key.');

    // No scope is shown until there is something to scope.
    expect(planOf('kill', { tenant: '  ', run: '', rotate: false }).scope).toBeUndefined();
    expect(planOf('recover', { tenant: '', run: 'ignored', rotate: true }).scope).toBeUndefined();

    const recover = planOf('recover', { tenant: 'tenant-acme', run: 'ignored', rotate: true });
    expect(recover).toMatchObject({ writes: true, scopeKind: 'Tenant', scope: 'TENANT:tenant-acme' });
    expect(ALL(recover)).toContain('the kill generation you reviewed');
    expect(ALL(recover)).toContain('Stopped workloads stay stopped');

    for (const op of ['state', 'report'] as const) {
      const read = planOf(op, { tenant: 'tenant-acme', run: '', rotate: true });
      expect(read.writes).toBe(false);
      expect(read.scope).toBeUndefined();
      expect(read.effects[0]).toBe('Read-only: it changes nothing.');
    }
    expect(OPERATIONS.map(([m, o]) => [m, o.writes])).toEqual([
      ['kill', true],
      ['recover', true],
      ['state', false],
      ['report', false],
    ]);
    for (const op of ['kill', 'recover', 'state', 'report'] as const) {
      for (const p of [planOf(op, { tenant: 't', run: '', rotate: true }), planOf(op, { tenant: 't', run: 'r', rotate: true })]) {
        expect(ALL(p)).not.toMatch(/\b(safe|guaranteed|complete|contained)\b/i);
      }
    }
  });
});
