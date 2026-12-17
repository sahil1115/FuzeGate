import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it } from 'vitest';
import { App } from '../App';
import { installPreview } from './backend';

const realFetch = window.fetch.bind(window);

afterEach(() => {
  window.fetch = realFetch;
  document.querySelectorAll('.preview-banner').forEach((b) => {
    b.remove();
  });
  window.location.hash = '';
});

describe('public preview (synthetic data)', () => {
  it('[AT-PAGES-02] is labelled synthetic, signs in as a synthetic approver and decides in memory only', async () => {
    installPreview();
    expect(screen.getByRole('note', { name: 'Synthetic preview' })).toHaveTextContent('Not connected to FuzeGate');
    window.location.hash = '#/approvals/apr-71c2e0aa';
    const user = userEvent.setup();
    render(<App />);
    const budget = await screen.findByRole('region', { name: 'Task budget (advisory)' }, { timeout: 3000 });
    expect(within(budget).getByRole('note', { name: 'Budget outlook' })).toHaveTextContent('would leave 90.00 USD');
    await user.type(screen.getByLabelText(/Type the Target exactly/), 'order-A-1004');
    await user.type(screen.getByLabelText(/Type the Amount exactly/), '25.00 USD');
    await user.click(screen.getByRole('button', { name: 'Approve this exact action' }));
    expect(await screen.findByText(/Recorded APPROVE/, {}, { timeout: 3000 })).toBeInTheDocument();
    // Anything other than an approval decision is refused: the preview changes nothing else.
    const refused = await window.fetch('/console/v1/tasks/task-refunds-cust-a-0001/lifecycle', { method: 'POST', body: '{}' });
    expect(refused.status).toBe(403);
    const admin = await window.fetch('/v1/admin/kills', { method: 'POST', body: '{}' });
    expect(admin.status).toBe(503);
  });

  it('[AT-PAGES-03] every pending synthetic approval opens without an error', async () => {
    installPreview();
    const list = (await (await window.fetch('/console/v1/approvals')).json()) as { approvals: { approval_id: string }[] };
    expect(list.approvals.length).toBeGreaterThan(0);
    for (const { approval_id: id } of list.approvals) {
      window.location.hash = `#/approvals/${id}`;
      const { unmount } = render(<App />);
      await screen.findByRole('list', { name: 'Request facts' }, { timeout: 3000 });
      expect(screen.queryByRole('alert'), id).toBeNull();
      unmount();
    }
  });
});
