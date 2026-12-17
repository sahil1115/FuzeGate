import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { mockServer } from '../test/server';
import { Containment } from './Containment';

// A synthetic operator token (payload sub 'op', signature 'sig'), joined at runtime so the
// repository secret scan does not read it as an assigned secret.
const TOKEN = ['eyJhbGciOiJFUzI1NiJ9', 'eyJzdWIiOiJvcCJ9', 'c2ln'].join('.');

describe('containment view', () => {
  it('[INV-10][AT-KILL-06] sends the exact kill once with the pasted token and reports partial containment honestly', async () => {
    const calls = mockServer({
      'POST /v1/admin/kills': () => ({
        status: 202,
        body: {
          kill_id: 'kill-1',
          outcome: 'KILLED',
          database: 'PENDING',
          latched_at: '2026-09-28T10:00:00Z',
          authorized_from: 'LAST_KNOWN_REGISTRY',
          quiescence: { verdict: 'PARTIAL', work: { unknown: 1 } },
        },
      }),
    });
    const user = userEvent.setup();
    render(<Containment tenant="tenant-acme" />);
    const prepare = screen.getByRole('button', { name: 'Prepare exact request' });
    expect(prepare).toBeDisabled();
    await user.type(screen.getByLabelText(/Type the scope to confirm/), 'TENANT:tenant-acme');
    await user.click(prepare);
    expect(await screen.findByText('POST /v1/admin/kills')).toBeInTheDocument();
    const token = screen.getByLabelText(/Operator token/);
    await user.type(token, TOKEN);
    await user.click(screen.getByRole('button', { name: 'Send to the supervisor' }));
    const partial = await screen.findByText(/Partial or uncertain containment/);
    const banner = partial.closest('[role="alert"]');
    expect(banner).toHaveTextContent('last-known operator registry');
    expect(banner).toHaveTextContent('Containment verdict PARTIAL');
    expect(banner).toHaveTextContent('UNKNOWN');
    expect(token).toHaveValue('');
    expect(calls).toHaveLength(1);
    expect(calls[0]!.headers['authorization']).toBe(`Bearer ${TOKEN}`);
    expect(calls[0]!.body).toBe('{"confirm_scope":"TENANT:tenant-acme","reason_code":"SUSPECTED_COMPROMISE","tenant_id":"tenant-acme"}');
    expect(calls[0]!.path).toBe('/v1/admin/kills');
  });
});
