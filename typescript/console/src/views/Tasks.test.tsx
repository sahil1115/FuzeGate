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

  it('[AT-UI-07] the readable contract shows every field it does not model, and the full record is one click away', async () => {
    const contract = TASK_DOC['contract'] as JsonObject;
    const changed: JsonObject = {
      ...contract,
      resources: [
        { kind: 'ORDER', mode: 'EXACT', resource_id: 'order-A-1', resource_note: 'NOTE_ON_RESOURCE' },
        { kind: 'ORDER', mode: 'SELECTOR', selector: { field: 'CUSTOMER_ID', values: ['cust-A'], membership: 'CURRENT', max_members: 20 } },
      ],
      approval_obligations: [
        { operation: 'refund.create', obligation: 'EXACT_ACTION_APPROVAL', approval_tier: 'PRIVILEGED', threshold: { minor_units: 1000, currency: 'USD' } },
      ],
      future_field: 'FUTURE_VALUE',
    };
    mockServer({ 'GET /console/v1/tasks/task-wide': { ...TASK_DOC, contract: changed } });
    render(<TaskDetail id="task-wide" />);
    const region = await screen.findByRole('region', { name: 'Contract (authorization boundary)' });
    const resources = within(region).getByRole('list', { name: 'Resources' });
    expect(within(resources).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      'ORDERorder-A-1 (exact)resource_note NOTE_ON_RESOURCE',
      'ORDERmode SELECTORselector field CUSTOMER_IDvalues cust-Amembership CURRENTmax_members 20',
    ]);
    expect(within(region).getByRole('list', { name: 'Approval obligations' })).toHaveTextContent(
      'refund.create obligation EXACT_ACTION_APPROVALapproval_tier PRIVILEGEDthreshold minor_units 1000currency USD',
    );
    expect(within(region).getByRole('list', { name: 'Allowed operations' })).toHaveTextContent('refund.createsupport.read');
    expect(within(region).getByRole('list', { name: 'Prohibited operations' })).toHaveTextContent('model.generate');
    expect(within(region).getByLabelText('Other contract fields')).toHaveTextContent('future_fieldFUTURE_VALUE');
    const record = within(region).getByLabelText('Full contract record');
    for (const key of Object.keys(changed)) expect(record).toHaveTextContent(key);
    // The one-line scope comes from deterministic fields only, never the objective text.
    const line = document.querySelector('.scope-line');
    expect(line).toHaveTextContent('refund.create and support.read on 1 exact and 1 selector ORDER resources in PRODUCTION, at most 50.00 USD in total.');
    expect(line).not.toHaveTextContent('everyone');
  });

  it('[AT-UI-08] the glance tiles show what is left, and an unreadable budget is never shown as headroom', async () => {
    mockServer({ 'GET /console/v1/tasks/task-wide': TASK_DOC });
    const { container, unmount } = render(<TaskDetail id="task-wide" />);
    const glance = await screen.findByRole('list', { name: 'Task at a glance' });
    const tiles = within(glance).getAllByRole('listitem').map((li) => li.textContent);
    expect(tiles.slice(0, 3)).toEqual([
      'Money left5.00 USDof 50.00 USD · 15.00 USD used · 30.00 USD held (30.00 USD UNKNOWN)',
      'Effects left0of 3 · 1 used · 2 held (2 UNKNOWN)',
      'UNKNOWN outcomes2Reconciliation OUTSTANDING',
    ]);
    expect(tiles[3]).toMatch(/^Validity window/);
    // The stop controls and tenant containment sit together in the rail, beside the contract.
    const rail = container.querySelector('.task-rail');
    expect(rail).toContainElement(screen.getByRole('group', { name: 'Lifecycle changes' }));
    expect(rail).toContainElement(screen.getByRole('note', { name: 'Lifecycle is not current authority' }));
    unmount();

    const summary = TASK_DOC['summary'] as JsonObject;
    mockServer({ 'GET /console/v1/tasks/task-wide': { ...TASK_DOC, summary: { ...summary, budget: { schema_version: 'other' } } } });
    render(<TaskDetail id="task-wide" />);
    const unavailable = await screen.findByRole('list', { name: 'Task at a glance' });
    expect(within(unavailable).getAllByRole('listitem')[0]).toHaveTextContent('Budget leftNot availableThis does not mean budget is left.');
    expect(unavailable).not.toHaveTextContent('USD');
    expect(unavailable).not.toHaveTextContent('Effects left');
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
