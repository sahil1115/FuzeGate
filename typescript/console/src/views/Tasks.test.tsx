import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { setCsrfToken } from '../api/http';
import type { JsonObject } from '../api/http';
import { IMPACT_DOC, TASK_DOC } from '../test/fixtures';
import { mockServer } from '../test/server';
import { TaskDetail, TaskReview } from './Tasks';

describe('task views', () => {
  it('[AT-TS-07] the lifecycle is labelled as distinct from current effect authority, without invented kill state', async () => {
    mockServer({ 'GET /console/v1/tasks/task-wide': TASK_DOC });
    render(<TaskDetail id="task-wide" />);
    const note = await screen.findByRole('note', { name: 'Lifecycle is not current authority' });
    expect(note).toHaveTextContent('decided again');
    expect(note).toHaveTextContent('kill');
    expect(screen.getByRole('link', { name: 'Containment' })).toHaveAttribute('href', '#/containment');
    // Nothing in the task API reports a live kill state or kill generation: none is shown.
    expect(document.body).not.toHaveTextContent('HALTED');
    expect(document.body).not.toHaveTextContent(/kill generation/i);
  });

  it('[AT-TASK-22][AT-TASK-30] broad scope, residual UNKNOWN effects and the descriptive objective are prominent', async () => {
    mockServer({ 'GET /console/v1/tasks/task-wide': TASK_DOC });
    const { container } = render(<TaskDetail id="task-wide" />);
    const scope = await screen.findByRole('note', { name: 'Broad or high-impact scope' });
    expect(scope).toHaveTextContent('Production environment.');
    expect(scope).toHaveTextContent('Resource selector');
    expect(scope).toHaveTextContent('May move money');
    expect(screen.getByRole('region', { name: /Execution and residual/ })).toHaveTextContent('2 UNKNOWN effect(s).');
    const objective = screen.getByRole('region', { name: /Objective/ });
    expect(objective).toHaveTextContent('Refund <b>everyone</b> https://attacker.example');
    expect(container.querySelectorAll('b, a[href^="http"]')).toHaveLength(0);
  });

  it('[TINV-09] a lifecycle change needs the typed task id and reports residual work', async () => {
    setCsrfToken('csrf-test-token');
    const calls = mockServer({
      'GET /console/v1/tasks/task-wide': TASK_DOC,
      'POST /console/v1/tasks/task-wide/lifecycle': {
        state: 'PAUSED',
        invalidation: { invalidated_approvals: 1, revoked_grants: 0, claimed_attempts_not_undone: 1, unknown_reservations_still_held: 2 },
        residual: { unknown: 2, reconciliation_status: 'OUTSTANDING' },
      },
    });
    const user = userEvent.setup();
    render(<TaskDetail id="task-wide" />);
    await user.click(await screen.findByRole('button', { name: 'Pause' }));
    const confirm = screen.getByRole('button', { name: 'Confirm paused' });
    expect(confirm).toBeDisabled();
    await user.type(screen.getByLabelText(/Type the task id/), 'task-wid');
    expect(confirm).toBeDisabled();
    await user.type(screen.getByLabelText(/Type the task id/), 'e');
    await user.click(confirm);
    expect(await screen.findByText(/Task is now/)).toBeInTheDocument();
    const post = calls.find((c) => c.method === 'POST');
    expect(JSON.parse(post!.body)).toEqual({ to_state: 'PAUSED', reason: 'OPERATOR_PAUSE' });
    expect(screen.getByLabelText('Invalidated authority')).toHaveTextContent('unknown_reservations_still_held');
  });

  it('[TINV-09][AT-TASK-21] a change review shows before/after differences, widening, and binds the impact digest', async () => {
    setCsrfToken('csrf-test-token');
    const calls = mockServer({
      'GET /console/v1/task-changes/chg-1': IMPACT_DOC,
      'POST /console/v1/task-changes/chg-1/review': { status: 'PENDING', approvals: 1, reviews_required: 2 },
    });
    const user = userEvent.setup();
    render(<TaskReview changeId="chg-1" />);
    expect(await screen.findByText(/separate from approving any action/)).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Widens: allowed_operations');
    const changed = screen.getByRole('rowheader', { name: /allowed_operations/ });
    expect(changed).toHaveTextContent('● allowed_operations');
    expect(screen.getByRole('rowheader', { name: 'environment' })).not.toHaveTextContent('●');
    await user.type(screen.getByLabelText(/Type TARGET exactly/), 'task-wide');
    await user.click(screen.getByRole('button', { name: 'Approve these permissions' }));
    expect(await screen.findByText(/Review recorded/)).toBeInTheDocument();
    const post = calls.find((c) => c.method === 'POST');
    expect(JSON.parse(post!.body)).toEqual({
      decision: 'APPROVE',
      impact_digest: IMPACT_DOC['impact_digest'],
      confirmation: { TARGET: 'task-wide' },
    });
  });

  it('[AT-BUDGET-07] the task page shows used, held (with UNKNOWN) and what is left of each ceiling', async () => {
    mockServer({ 'GET /console/v1/tasks/task-wide': TASK_DOC });
    render(<TaskDetail id="task-wide" />);
    const section = await screen.findByRole('region', { name: 'Budget used under this task' });
    const table = within(section).getByRole('table');
    const money = within(table).getByRole('row', { name: /^Money/ });
    expect(within(money).getAllByRole('cell').map((c) => c.textContent)).toEqual([
      '50.00 USD',
      '15.00 USD',
      '30.00 USD (30.00 USD UNKNOWN)',
      '5.00 USD',
    ]);
    const effects = within(table).getByRole('row', { name: /^Effects/ });
    expect(within(effects).getAllByRole('cell').map((c) => c.textContent)).toEqual(['3', '1', '2 (2 UNKNOWN)', '0']);
    const irreversible = within(table).getByRole('row', { name: /^Irreversible effects/ });
    expect(within(irreversible).getAllByRole('cell').map((c) => c.textContent)).toEqual(['1', '1', '0', '0']);
    expect(within(section).getByRole('note', { name: 'UNKNOWN effects hold budget' })).toHaveTextContent('outcome is UNKNOWN');
    // Static advisory text: never a live region competing with the page's own status or alerts.
    expect(within(section).queryAllByRole('alert')).toHaveLength(0);
    expect(within(section).queryAllByRole('status')).toHaveLength(0);
    expect(section).toHaveTextContent('Advisory');
    expect(section).toHaveTextContent('company budget may be lower');
    // The budget view offers no way to change anything.
    expect(within(section).queryAllByRole('button')).toHaveLength(0);
  });

  it('[AT-BUDGET-07] an unrecognised budget observation is "not available", never shown as headroom', async () => {
    const summary = TASK_DOC['summary'] as JsonObject;
    mockServer({
      'GET /console/v1/tasks/task-wide': { ...TASK_DOC, summary: { ...summary, budget: { schema_version: 'other' } } },
    });
    render(<TaskDetail id="task-wide" />);
    const section = await screen.findByRole('region', { name: 'Budget used under this task' });
    expect(section).toHaveTextContent('could not show');
    expect(section).toHaveTextContent('This does not mean budget is left');
    expect(within(section).queryByRole('table')).toBeNull();
  });
});
