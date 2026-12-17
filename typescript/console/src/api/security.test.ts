import { describe, expect, it } from 'vitest';
import { displayText } from '../lib/text';
import { canonical, prepareKill, prepareRecovery, PrepareError } from './admin';
import { getJson, postJson, setCsrfToken } from './http';
import { mockServer } from '../test/server';

describe('console request safety', () => {
  it('[AT-REL-04] makes hidden and direction-changing characters visible and bounds long text', () => {
    const shown = displayText('pay\u202Eevil\u200B\u0007 ok', 20);
    expect(shown.text).toBe('pay[U+202E]evil[U+20');
    expect(shown.hiddenCharacters).toBe(3);
    expect(shown.truncated).toBe(true);
  });

  it('[ADV-05] only same-origin console and admin paths can be requested; writes need the CSRF token', async () => {
    const calls = mockServer({ 'GET /console/v1/coverage': { surfaces: [] } });
    for (const path of ['https://attacker.example/console/v1/coverage', '//attacker.example/x', '/console/v1/../../etc', '/api/other']) {
      await expect(getJson(path)).rejects.toMatchObject({ code: 'INVALID_PATH' });
    }
    await expect(postJson('/console/v1/session/logout', null)).rejects.toMatchObject({ code: 'UNAUTHENTICATED' });
    expect(calls).toHaveLength(0);
    setCsrfToken('t');
    await getJson('/console/v1/coverage');
    expect(calls).toHaveLength(1);
  });

  it('[AT-KILL-03] a kill request is prepared only for the exact scope the operator typed', () => {
    expect(() =>
      prepareKill({ tenant: 'tenant-acme', run: 'run-1', reasonCode: 'SUSPECTED_COMPROMISE', rotateCredentials: false, confirmScope: 'TENANT:tenant-acme' }),
    ).toThrow(PrepareError);
    expect(() =>
      prepareKill({ tenant: 'tenant-acme', run: '', reasonCode: 'SUSPECTED_COMPROMISE', rotateCredentials: false, confirmScope: 'TENANT:tenant-acm' }),
    ).toThrow(PrepareError);
    const run = prepareKill({ tenant: 'tenant-acme', run: 'run-1', reasonCode: 'SUSPECTED_COMPROMISE', rotateCredentials: true, confirmScope: 'RUN:run-1' });
    expect(run.body).toBe(
      '{"confirm_scope":"RUN:run-1","reason_code":"SUSPECTED_COMPROMISE","rotate_credentials":true,"run_id":"run-1","tenant_id":"tenant-acme"}',
    );
    expect(run.path).toBe('/v1/admin/kills');
    expect(() =>
      prepareKill({ tenant: 'tenant acme', run: '', reasonCode: 'X', rotateCredentials: false, confirmScope: 'TENANT:tenant acme' }),
    ).toThrow(PrepareError);
    const recovery = prepareRecovery({ tenant: 'tenant-acme', expectedGeneration: '4', reasonCode: 'INCIDENT_RESOLVED', confirmScope: 'TENANT:tenant-acme' });
    expect(recovery.body).toBe(canonical({ tenant_id: 'tenant-acme', expected_generation: 4, reason_code: 'INCIDENT_RESOLVED', confirm_scope: 'TENANT:tenant-acme' }));
  });
});
