import { readFileSync } from 'node:fs';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { parseRoute } from '../router';
import { Setup } from './Setup';

/** Captures the exported draft without any real download or network. */
function captureDownloads(): { texts: string[]; names: string[] } {
  const texts: string[] = [];
  const names: string[] = [];
  const holder: { blob: Blob | null } = { blob: null };
  Object.defineProperty(URL, 'createObjectURL', {
    configurable: true,
    value: vi.fn((b: Blob) => {
      holder.blob = b;
      return 'blob:local-draft';
    }),
  });
  Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    names.push(this.download);
    if (holder.blob !== null) void holder.blob.text().then((t) => texts.push(t));
  });
  return { texts, names };
}

const step = (name: RegExp) => within(screen.getByRole('navigation', { name: 'Setup steps' })).getByRole('button', { name });

describe('setup draft (ENV-LOCAL development preview)', () => {
  it('[AT-SETUP-01] enterprise and managed-individual drafts show mode-specific fields and owners', async () => {
    const user = userEvent.setup();
    render(<Setup />);
    // Enterprise: the customer's administrators supply everything, including custody.
    await user.click(step(/Administrators/));
    expect(screen.getByLabelText(/Customer security administrator/)).toBeInTheDocument();
    await user.click(step(/Custody/));
    expect(screen.getByLabelText(/Current-authority operator/)).toBeEnabled();

    // Managed individual: the customer supplies only their own account.
    await user.click(screen.getByRole('radio', { name: /Individual, managed by FuzeGate/ }));
    expect(screen.getByRole('heading', { level: 2, name: 'Your account' })).toBeInTheDocument();
    expect(screen.getByLabelText(/Account owner name/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Customer security administrator/)).toBeNull();
    await user.click(step(/Custody .*— FuzeGate/));
    expect(screen.getByText(/FuzeGate-managed infrastructure requirement/)).toBeInTheDocument();
    expect(screen.queryByRole('textbox')).toBeNull();
    expect(screen.getAllByText(/Awaiting FuzeGate setup/).length).toBeGreaterThan(10);

    // The synthetic operator preview edits platform rows; the customer's own rows become read-only.
    await user.click(screen.getByRole('radio', { name: /FuzeGate operator \(synthetic preview/ }));
    expect(screen.getByLabelText(/Current-authority operator/)).toBeEnabled();
    await user.click(step(/Your account .*— you/));
    expect(screen.queryByRole('textbox')).toBeNull();
    expect(screen.getAllByText(/Awaiting the customer/).length).toBeGreaterThan(0);
  });

  it('[AT-SETUP-02] draft values survive step and mode changes; reset discards only after confirmation', async () => {
    const user = userEvent.setup();
    render(<Setup />);
    await user.type(screen.getByLabelText(/Environment name/), 'sandbox-1');
    await user.click(screen.getByRole('button', { name: 'Next' }));
    await user.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByLabelText(/Environment name/)).toHaveValue('sandbox-1');

    await user.click(screen.getByRole('radio', { name: /Individual, managed by FuzeGate/ }));
    await user.type(screen.getByLabelText(/Account owner name/), 'Synthetic Owner');
    await user.click(screen.getByRole('radio', { name: /Enterprise, customer-operated/ }));
    expect(screen.getByLabelText(/Environment name/)).toHaveValue('sandbox-1');
    await user.click(screen.getByRole('radio', { name: /Individual, managed by FuzeGate/ }));
    expect(screen.getByLabelText(/Account owner name/)).toHaveValue('Synthetic Owner');

    await user.click(screen.getByRole('radio', { name: /Enterprise, customer-operated/ }));
    await user.click(step(/Review/));
    await user.click(screen.getByRole('button', { name: 'Reset draft' }));
    await user.click(screen.getByRole('button', { name: 'Keep the draft' }));
    expect(screen.getByText(/1 of \d+ required items/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Reset draft' }));
    await user.click(screen.getByRole('button', { name: 'Confirm: discard this draft' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Organization and deployment' })).toBeInTheDocument();
    expect(screen.getByLabelText(/Environment name/)).toHaveValue('');
    // The other mode's draft is untouched by this reset.
    await user.click(screen.getByRole('radio', { name: /Individual, managed by FuzeGate/ }));
    expect(screen.getByLabelText(/Account owner name/)).toHaveValue('Synthetic Owner');
  });

  it('[AT-SETUP-03] malformed, secret-looking and conflicting values are flagged; incomplete drafts are allowed', async () => {
    const user = userEvent.setup();
    render(<Setup />);
    const env = screen.getByLabelText(/Environment name/);
    await user.type(env, 'has space');
    expect(env).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByText(/Use letters, digits, dot, dash or underscore/)).toBeInTheDocument();

    await user.click(step(/Human identity/));
    const issuer = screen.getByLabelText(/OIDC issuer URL/);
    await user.type(issuer, 'http://login.example.test');
    expect(screen.getByText('Only https addresses are accepted.')).toBeInTheDocument();
    await user.clear(issuer);
    await user.type(issuer, 'https://user:pw@login.example.test');
    expect(screen.getByText('Addresses must not contain credentials.')).toBeInTheDocument();
    await user.clear(issuer);
    await user.type(issuer, 'https://login.example.test/realm');
    expect(issuer).toHaveAttribute('aria-invalid', 'false');
    await user.type(screen.getByLabelText(/Accepted MFA claims/), 'password=hunter2');
    expect(screen.getByText(/This looks like a secret/)).toBeInTheDocument();

    await user.click(step(/Administrators/));
    await user.type(screen.getByLabelText(/^Provisioner/), 'Alex Example');
    await user.type(screen.getByLabelText(/Independent attestor/), 'alex example');
    expect(screen.getByText('The attestor must differ from the provisioner.')).toBeInTheDocument();

    await user.click(step(/Review/));
    const list = screen.getByRole('list', { name: 'Missing or invalid items' });
    expect(list).toHaveTextContent('TA-01 · Organization or account owner: MISSING');
    expect(list).toHaveTextContent('TA-02 · Independent attestor: INVALID The attestor must differ from the provisioner.');
    expect(screen.getByText(/^Information supplied$/).parentElement).toHaveTextContent(/2 of \d+ required items/);
    expect(screen.getByRole('button', { name: 'Export untrusted draft (JSON)' })).toBeEnabled();
  });

  it('[AT-SETUP-04] typed values render as inert text everywhere, including hostile markup and hidden characters', async () => {
    const user = userEvent.setup();
    const { container } = render(<Setup />);
    await user.type(screen.getByLabelText(/Organization or account owner/), '<img src=x onerror=alert(1)>');
    await user.type(screen.getByLabelText(/Network boundary|Private network boundary/), 'vpc\u202eexe.txt');
    await user.click(step(/Review/));
    const summary = container.querySelector('dl[aria-label="Summary: Organization and deployment"]');
    expect(summary).toHaveTextContent('<img src=x onerror=alert(1)>');
    expect(screen.getAllByRole('note').some((n) => /hidden or direction-changing/.test(n.textContent))).toBe(true);
    expect(container.querySelectorAll('img, iframe, script, object, embed, a[href^="http"]')).toHaveLength(0);
  });

  it('[AT-SETUP-05] export is a versioned, labelled untrusted draft holding only well-formed non-secret values', async () => {
    const downloads = captureDownloads();
    const user = userEvent.setup();
    render(<Setup />);
    await user.type(screen.getByLabelText(/Home cell ID/), 'cell-a');
    await user.click(step(/Human identity/));
    await user.type(screen.getByLabelText(/OIDC issuer URL/), 'https://login.example.test/realm');
    // A synthetic JWT-shaped value (header alg HS256, payload sub 12345, signature 'sig'), joined at
    // runtime so the repository secret scan does not read it as an assigned secret.
    const fakeJwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NSJ9', 'sig'].join('.');
    await user.type(screen.getByLabelText(/Accepted MFA claims/), `token: ${fakeJwt}`);
    await user.click(step(/Review/));
    await user.click(screen.getByRole('button', { name: 'Export untrusted draft (JSON)' }));
    await vi.waitFor(() => {
      expect(downloads.texts).toHaveLength(1);
    });
    expect(downloads.names).toEqual(['fuzegate-setup-draft-UNTRUSTED-ENTERPRISE_CUSTOMER_OPERATED-v1.json']);
    const draft = JSON.parse(downloads.texts[0]!) as Record<string, unknown>;
    expect(draft).toMatchObject({
      schema: 'fuzegate.setup-draft.v1',
      draft_status: 'UNTRUSTED_DRAFT',
      requested_mode: 'ENTERPRISE_CUSTOMER_OPERATED',
      trusted_admission_fact: false,
      verified: false,
      approved: false,
    });
    expect(String(draft['notice'])).toContain('unsuitable for direct application as deployment or authority configuration');
    const fields = draft['fields'] as Record<string, { value: string | null; status: string; supplied_by: string }>;
    expect(fields['home_cell_id']).toEqual({ row: 'TA-01', supplied_by: 'customer', status: 'supplied', value: 'cell-a' });
    expect(fields['oidc_issuer']?.value).toBe('https://login.example.test/realm');
    expect(fields['mfa_claims']).toMatchObject({ status: 'invalid', value: null });
    expect(downloads.texts[0]).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(Object.keys(fields).filter((k) => /password|token|private|secret_value/i.test(k))).toEqual([]);
    expect(draft['missing']).toContain('org_owner');
    expect(screen.getByText('Exported draft — untrusted input')).toBeInTheDocument();
  });

  it('[AT-SETUP-06] the workflow is keyboard operable and focus follows the current step', async () => {
    const user = userEvent.setup();
    render(<Setup />);
    const steps = within(screen.getByRole('navigation', { name: 'Setup steps' })).getAllByRole('button');
    steps[0]!.focus();
    await user.tab();
    expect(steps[1]).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(screen.getByRole('heading', { level: 2, name: 'Administrators' })).toHaveFocus();
    expect(steps[1]).toHaveAttribute('aria-current', 'step');
    await user.tab();
    expect(screen.getByLabelText(/Customer security administrator/)).toHaveFocus();
    await user.keyboard('Pat Example');
    screen.getByRole('button', { name: 'Next' }).focus();
    await user.keyboard('{Enter}');
    expect(screen.getByRole('heading', { level: 2, name: 'Human identity' })).toHaveFocus();
  });

  it('[AT-SETUP-07] no network or privileged call is made and the source has no activation, attestation or API path', async () => {
    const fetchSpy = vi.fn(() => Promise.reject(new Error('no network expected')));
    vi.stubGlobal('fetch', fetchSpy);
    const xhr = vi.fn();
    vi.stubGlobal('XMLHttpRequest', xhr);
    captureDownloads();
    const user = userEvent.setup();
    render(<Setup />);
    await user.click(step(/Human identity/));
    await user.type(screen.getByLabelText(/OIDC issuer URL/), 'https://idp.example.test/');
    await user.click(step(/Operator identity/));
    await user.type(screen.getByLabelText(/Operator issuer URL/), 'https://ops.example.test/');
    await user.click(step(/Review/));
    await user.click(screen.getByRole('button', { name: 'Export untrusted draft (JSON)' }));
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(xhr).not.toHaveBeenCalled();
    vi.unstubAllGlobals();

    for (const file of ['src/views/Setup.tsx', 'src/setup/draft.ts']) {
      const source = readFileSync(file, 'utf8');
      expect(source).not.toMatch(/\bfetch\(|XMLHttpRequest\(|sendBeacon|new WebSocket|EventSource|from '\.\.\/api/);
      expect(source).not.toMatch(/\/console\/v1|\/v1\/admin|LocalTenantRegistry|localStorage|sessionStorage/);
    }
  });

  it('[AT-SETUP-08] the setup route exists only in development builds', () => {
    expect(import.meta.env.DEV).toBe(true);
    expect(parseRoute('#/setup')).toEqual({ view: 'setup' });
    expect(parseRoute('#/setup/activate')).toEqual({ view: 'approvals' });
  });
});
