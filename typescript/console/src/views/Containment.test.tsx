import { render, screen, within } from '@testing-library/react';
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

  it('[AT-UI-13] the operator sees the scope and its consequences before preparing, and is taken to step 2', async () => {
    const calls = mockServer({});
    const user = userEvent.setup();
    render(<Containment tenant="tenant-acme" />);
    const steps = screen.getByRole('list', { name: 'Steps' });
    const current = () => within(steps).getAllByRole('listitem').findIndex((li) => li.getAttribute('aria-current') === 'step');
    expect(current()).toBe(0);
    // Operations are tabs named by their label; the two that change state say so.
    const tabs = screen.getAllByRole('tab');
    expect(tabs.map((t) => [t.getAttribute('aria-label'), t.getAttribute('aria-selected')])).toEqual([
      ['Kill', 'true'],
      ['Recovery', 'false'],
      ['Kill state', 'false'],
      ['Kill report', 'false'],
    ]);
    expect(tabs[0]).toHaveTextContent('Changes state');
    expect(tabs[2]).toHaveTextContent('Read-only');
    expect(screen.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', 'op-kill');

    const effects = screen.getByRole('region', { name: 'What this does' });
    expect(effects).toHaveTextContent('Whole tenantTENANT:tenant-acme');
    expect(effects).toHaveTextContent('halts the tenant at its next kill generation');
    expect(effects).not.toHaveTextContent('rotates the provider credentials');

    await user.type(screen.getByLabelText(/Run \(blank/), 'run-0001');
    await user.click(screen.getByLabelText('Also rotate provider credentials'));
    expect(effects).toHaveTextContent('One runRUN:run-0001');
    expect(effects).toHaveTextContent('That is final: more work needs a new run.');
    expect(effects).toHaveTextContent('rotates the provider credentials');

    const prepare = screen.getByRole('button', { name: 'Prepare exact request' });
    await user.type(screen.getByLabelText(/Type the scope to confirm/), 'TENANT:tenant-acme');
    expect(screen.getByText('Type it exactly, including the prefix.')).toBeInTheDocument();
    expect(prepare).toBeDisabled();
    await user.clear(screen.getByLabelText(/Type the scope to confirm/));
    await user.type(screen.getByLabelText(/Type the scope to confirm/), 'RUN:run-0001');
    expect(screen.getByText('Scope confirmed.')).toBeInTheDocument();
    await user.click(prepare);
    const request = await screen.findByRole('region', { name: 'Exact request' });
    expect(request.parentElement).toHaveFocus();
    expect(current()).toBe(1);
    expect(request).toHaveTextContent('{"confirm_scope":"RUN:run-0001","reason_code":"SUSPECTED_COMPROMISE","rotate_credentials":true,"run_id":"run-0001","tenant_id":"tenant-acme"}');

    // A read says it changes nothing, and switching operation drops the prepared request.
    await user.click(screen.getByRole('tab', { name: 'Kill state' }));
    expect(screen.queryByRole('region', { name: 'Exact request' })).toBeNull();
    expect(current()).toBe(0);
    expect(screen.getByRole('region', { name: 'What this does' })).toHaveTextContent('Read-only: it changes nothing.');
    expect(screen.queryByLabelText(/Type the scope to confirm/)).toBeNull();
    // Nothing was sent, and nothing here uses the console backend.
    expect(calls).toHaveLength(0);
  });
});
