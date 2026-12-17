import { useState } from 'react';
import { consoleApi } from '../api/console';
import type { Json, JsonObject } from '../api/http';
import { arr, isObject, num, obj, objects, optObj, str, strings } from '../api/json';
import { Digest, Field, JsonTree, Section, Status } from '../components/Fields';
import { useNow } from '../approvals/queue';
import { RouteLink } from '../components/RouteLink';
import { SafeText } from '../components/SafeText';
import { TenantContainmentPanel } from '../components/TenantContainmentPanel';
import { TaskBudgetSection } from './TaskBudget';
import { Inline, LifecycleTimeline, ScopeLine, ScopeView, TaskGlance } from './TaskScope';
import { Empty, ErrorState, Loading, useLoad } from '../components/States';

export function TaskList() {
  const [loaded, reload] = useLoad(() => consoleApi.tasks(), 'tasks');
  if (loaded.state === 'loading') return <Loading what="tasks" />;
  if (loaded.state === 'error') return <ErrorState error={loaded.error} onRetry={reload} />;
  const tasks = objects(loaded.data, 'tasks');
  const drafts = objects(loaded.data, 'drafts');
  return (
    <div>
      <h1>Tasks</h1>
      <p className="note">
        A task contract is the authorization boundary for an agent&apos;s actions. Its objective
        text is descriptive only.
      </p>
      <TenantContainmentPanel />
      <p>
        <a href="#/tasks/new">Set up a task from an approved template</a>
      </p>
      {tasks.length === 0 ? (
        <Empty>No tasks yet.</Empty>
      ) : (
        <table className="list">
          <caption className="visually-hidden">Tasks</caption>
          <thead>
            <tr>
              <th scope="col">Task</th>
              <th scope="col">State</th>
              <th scope="col">Version</th>
              <th scope="col">Environment</th>
              <th scope="col">UNKNOWN effects</th>
              <th scope="col">Reconciliation</th>
            </tr>
          </thead>
          <tbody>
            {tasks.map((t) => (
              <tr key={str(t, 'task_id')}>
                <td>
                  <RouteLink area="tasks" id={str(t, 'task_id')}>
                    <SafeText text={str(t, 'task_id')} />
                  </RouteLink>
                </td>
                <td>
                  <Status value={str(t, 'lifecycle_state')} />
                </td>
                <td>{num(t, 'contract_version')}</td>
                <td>
                  <Status value={str(t, 'environment')} />
                </td>
                <td>{num(t, 'unknown_effects') > 0 ? <Status value={`${num(t, 'unknown_effects')} UNKNOWN`} /> : '0'}</td>
                <td>
                  <Status value={str(t, 'reconciliation_status')} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h2>Drafts</h2>
      {drafts.length === 0 ? (
        <Empty>No open drafts.</Empty>
      ) : (
        <ul>
          {drafts.map((d) => (
            <li key={str(d, 'draft_id')}>
              <SafeText text={str(d, 'draft_id')} /> <Status value={str(d, 'status')} /> by{' '}
              <SafeText text={str(d, 'author_type')} />
              {strings(d, 'clarifications').length > 0 ? (
                <> — needs: <SafeText text={strings(d, 'clarifications').join(', ')} /></>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Scope features a reviewer must notice; shown before anything else. */
export function broadScope(contract: JsonObject): string[] {
  const out: string[] = [];
  if (contract['environment'] === 'PRODUCTION') out.push('Production environment.');
  const resources = objects(contract, 'resources');
  if (resources.some((r) => r['mode'] !== 'EXACT')) {
    out.push('Resource selector: the scope is not an exact list of resources.');
  }
  if (resources.length === 0) out.push('No resources listed.');
  if (resources.length > 5) out.push(`${resources.length} resources in scope.`);
  const ops = strings(contract, 'allowed_operations');
  if (ops.includes('refund.create')) out.push('May move money (refund.create).');
  if (ops.includes('customer.reply')) out.push('May send to customers (customer.reply).');
  const destinations = contract['destinations'];
  if (isObject(destinations)) {
    const classes = arr(destinations, 'allowed_destination_classes');
    if (classes.includes('CUSTOMER_CHANNEL')) out.push('Customer channel is an allowed destination.');
  }
  const validity = contract['validity'];
  if (isObject(validity)) {
    const from = Date.parse(str(validity, 'not_before'));
    const to = Date.parse(str(validity, 'expires_at'));
    if (to - from > 7 * 24 * 3600 * 1000) out.push('Valid for more than seven days.');
  }
  return out;
}

export function ContractView({ contract, now }: { contract: JsonObject; now: number }) {
  const objective = str(contract, 'objective');
  const warnings = broadScope(contract);
  return (
    <>
      {warnings.length > 0 ? (
        <div className="banner scope" role="note" aria-label="Broad or high-impact scope">
          <strong>Broad or high-impact scope:</strong>
          <ul>
            {warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}
      <ScopeView contract={contract} now={now} />
      <Section title="Objective (descriptive only, grants nothing)" tone="untrusted">
        <SafeText text={objective} block />
      </Section>
    </>
  );
}

const REASONS: Record<'PAUSED' | 'COMPLETED' | 'REVOKED', string[]> = {
  PAUSED: ['OPERATOR_PAUSE', 'INCIDENT_INVESTIGATION'],
  COMPLETED: ['WORK_COMPLETED'],
  REVOKED: ['SCOPE_ERROR', 'INCIDENT_CONTAINMENT', 'NO_LONGER_NEEDED'],
};

function LifecycleControls({ taskId, state, onDone }: { taskId: string; state: string; onDone: (report: JsonObject) => void }) {
  const [target, setTarget] = useState<'PAUSED' | 'COMPLETED' | 'REVOKED' | null>(null);
  const [reason, setReason] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  if (state !== 'ACTIVE' && state !== 'PAUSED') {
    return <p className="note">No lifecycle change is available from <Status value={state} />.</p>;
  }
  const options = state === 'ACTIVE' ? (['PAUSED', 'COMPLETED', 'REVOKED'] as const) : (['COMPLETED', 'REVOKED'] as const);
  return (
    <Section title="Lifecycle">
      <p className="note">
        Pausing, completing or revoking stops new effects at once. Effects already in flight or
        UNKNOWN are not undone; they stay visible and held for reconciliation.
        {state === 'PAUSED' ? ' Resuming needs a fresh resumption review.' : ''}
      </p>
      {state === 'PAUSED' ? (
        <p>
          <RouteLink area="tasks" id={taskId} suffix="review">
            Review resumption
          </RouteLink>
        </p>
      ) : null}
      <div className="actions" role="group" aria-label="Lifecycle changes">
        {options.map((o) => (
          <button
            key={o}
            type="button"
            aria-pressed={target === o}
            onClick={() => {
              setTarget(o);
              setReason(REASONS[o][0] ?? '');
              setConfirm('');
            }}
          >
            {o === 'PAUSED' ? 'Pause' : o === 'COMPLETED' ? 'Complete' : 'Revoke'}
          </button>
        ))}
      </div>
      {target !== null ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (confirm !== taskId || busy) return;
            setBusy(true);
            setError(null);
            consoleApi.lifecycle(taskId, target, reason).then(
              (r) => {
                setBusy(false);
                setTarget(null);
                onDone(r);
              },
              (err: unknown) => {
                setError(err);
                setBusy(false);
              },
            );
          }}
        >
          <label htmlFor="lifecycle-reason">Reason</label>
          <select id="lifecycle-reason" value={reason} onChange={(e) => { setReason(e.target.value); }}>
            {REASONS[target].map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <label htmlFor="lifecycle-confirm">Type the task id to confirm ({taskId})</label>
          <input
            id="lifecycle-confirm"
            autoComplete="off"
            spellCheck={false}
            value={confirm}
            onChange={(e) => {
              setConfirm(e.target.value);
            }}
          />
          <button type="submit" disabled={confirm !== taskId || busy}>
            Confirm {target.toLowerCase()}
          </button>
        </form>
      ) : null}
      {error !== null ? <ErrorState error={error} /> : null}
    </Section>
  );
}

/** What a lifecycle change did; kept by the task view across its reload. */
function ChangeReport({ report }: { report: JsonObject }) {
  return (
    <div className="banner ok" role="status">
      <p>
        Task is now <Status value={str(report, 'state')} />.
      </p>
      <JsonTree value={report['invalidation']} label="Invalidated authority" />
      <p>Outstanding work after the change (in flight and UNKNOWN effects are not undone):</p>
      <JsonTree value={report['residual']} label="Residual effects" />
    </div>
  );
}

function Residual({ summary }: { summary: JsonObject }) {
  const unknown = num(summary, 'unknown');
  return (
    <Section title="Execution and residual effects">
      {unknown > 0 ? (
        <p className="banner stale" role="alert">
          <strong>{unknown} UNKNOWN effect(s).</strong> Their outcome is not established; their
          reservations stay held until reconciliation.
        </p>
      ) : null}
      <dl>
        <Field label="Accepts new effects">{summary['accepts_new_effects'] === true ? 'yes' : 'no'}</Field>
        <Field label="Queued">{num(summary, 'queued')}</Field>
        <Field label="Committed, not sent">{num(summary, 'committed_unsent')}</Field>
        <Field label="In flight">{num(summary, 'in_flight')}</Field>
        <Field label="UNKNOWN">{unknown > 0 ? <Status value={`${unknown} UNKNOWN`} /> : '0'}</Field>
        <Field label="Established">{num(summary, 'established')}</Field>
        <Field label="Held reservations">{num(summary, 'held_reservations')}</Field>
        <Field label="Reconciliation">
          <Status value={str(summary, 'reconciliation_status')} />
        </Field>
      </dl>
    </Section>
  );
}

export function TaskDetail({ id }: { id: string }) {
  const [loaded, reload] = useLoad(() => consoleApi.task(id), `task:${id}`);
  const [change, setChange] = useState<JsonObject | null>(null);
  const now = useNow(30_000);
  const report = change === null ? null : <ChangeReport report={change} />;
  if (loaded.state === 'loading') {
    return (
      <>
        {report}
        <Loading what="the task" />
      </>
    );
  }
  if (loaded.state === 'error') return <ErrorState error={loaded.error} onRetry={reload} />;
  const t = loaded.data;
  const summary = obj(t, 'summary');
  const state = str(summary, 'lifecycle_state');
  const contract = obj(t, 'contract');
  const actions = objects(t, 'actions');
  return (
    <>
      {report}
      <div className="workspace-page task-page">
        <header className="task-hero">
          <p className="eyebrow">
            Task contract · version {num(summary, 'contract_version')} · lifecycle generation{' '}
            {num(summary, 'lifecycle_generation')}
          </p>
          <h1 tabIndex={-1}>
            Task <SafeText text={id} />
          </h1>
          <ScopeLine contract={contract} />
          <ul className="chips" aria-label="Task facts">
            <li className={`chip life ${state.toLowerCase()}`}>
              Lifecycle <Status value={state} />
            </li>
            <li className={contract['environment'] === 'PRODUCTION' ? 'chip caution' : 'chip'}>
              <Inline value={contract['environment']} />
            </li>
            <li className="chip">
              Principal <Inline value={contract['initiating_principal']} />
            </li>
          </ul>
        </header>
        <TaskGlance summary={summary} contract={contract} now={now} />
        <div className="task-layout">
          <div className="task-main">
            {state === 'DRAFT' ? (
              <p className="banner scope">
                This task is a draft and permits nothing.{' '}
                <RouteLink area="tasks" id={id} suffix="review">
                  Review activation
                </RouteLink>{' '}
                (a separate permission from approving actions).
              </p>
            ) : null}
            <ContractView contract={contract} now={now} />
            <TaskBudgetSection raw={summary['budget']} />
            <Residual summary={summary} />
            <Section title="Actions under this task">
              {actions.length === 0 ? (
                <Empty>No actions.</Empty>
              ) : (
                <div className="table-scroll" role="region" aria-label="Actions table" tabIndex={0}>
                  <table className="list">
                    <caption className="visually-hidden">Actions under this task</caption>
                    <thead>
                      <tr>
                        <th scope="col">Action</th>
                        <th scope="col">Operation</th>
                        <th scope="col">State</th>
                        <th scope="col">Last change</th>
                      </tr>
                    </thead>
                    <tbody>
                      {actions.map((a) => (
                        <tr key={str(a, 'action_id')}>
                          <td>
                            <RouteLink area="actions" id={str(a, 'action_id')}>
                              <SafeText text={str(a, 'action_id')} />
                            </RouteLink>
                          </td>
                          <td>
                            <SafeText text={str(a, 'operation')} />
                          </td>
                          <td>
                            <Status value={str(a, 'state')} />
                          </td>
                          <td className="muted">
                            {typeof a['updated_at'] === 'string' ? <SafeText text={a['updated_at']} /> : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>
            <Section title="Lifecycle events">
              <LifecycleTimeline events={t['lifecycle_events']} />
            </Section>
            <Section title="Contract versions">
              <ul>
                {objects(t, 'versions').map((v) => (
                  <li key={num(v, 'contract_version')}>
                    v{num(v, 'contract_version')} <Digest value={str(v, 'contract_digest')} />{' '}
                    <SafeText text={str(v, 'created_at')} />
                  </li>
                ))}
              </ul>
            </Section>
            <Section title="Change requests">
              {objects(t, 'change_requests').length === 0 ? (
                <Empty>No change requests.</Empty>
              ) : (
                <ul>
                  {objects(t, 'change_requests').map((c) => (
                    <li key={str(c, 'change_id')}>
                      <RouteLink area="task-changes" id={str(c, 'change_id')} suffix="review">
                        <SafeText text={str(c, 'change_id')} />
                      </RouteLink>{' '}
                      <Status value={str(c, 'status')} /> from v{num(c, 'base_contract_version')}
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          </div>
          <div className="task-rail">
            <LifecycleControls
              taskId={id}
              state={state}
              onDone={(r) => {
                setChange(r);
                reload();
              }}
            />
            <p className="note authority-note" role="note" aria-label="Lifecycle is not current authority">
              The lifecycle state is the task&apos;s own state, not current effect authority. Every action
              is decided again when it is requested: a tenant or run kill, an expired kill lease or a
              restore fence denies it even while the lifecycle stays ACTIVE. Kill state is managed in{' '}
              <a href="#/containment">Containment</a>.
            </p>
            <TenantContainmentPanel />
          </div>
        </div>
      </div>
    </>
  );
}

/** One permission field's before and after, compared by value. */
export function permissionDiff(before: JsonObject | undefined, after: JsonObject): { key: string; before: Json | undefined; after: Json | undefined; changed: boolean }[] {
  const keys = new Set([...Object.keys(after), ...Object.keys(before ?? {})]);
  return [...keys].sort().map((key) => {
    const b = before?.[key];
    const a = after[key];
    return { key, before: b, after: a, changed: JSON.stringify(b) !== JSON.stringify(a) };
  });
}

/** Activation, resumption or change review: a task permission, never an action approval. */
export function TaskReview({ taskId, changeId }: { taskId?: string; changeId?: string }) {
  const key = changeId !== undefined ? `change:${changeId}` : `impact:${taskId ?? ''}`;
  const [loaded, reload] = useLoad(
    () => (changeId !== undefined ? consoleApi.change(changeId) : consoleApi.impact(taskId ?? '')),
    key,
  );
  const [typed, setTyped] = useState<Record<string, string>>({});
  const [result, setResult] = useState<JsonObject | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  if (loaded.state === 'loading') return <Loading what="the task impact" />;
  if (loaded.state === 'error') return <ErrorState error={loaded.error} onRetry={reload} />;
  const impact = obj(loaded.data, 'impact');
  const digest = str(loaded.data, 'impact_digest');
  const review = obj(impact, 'review');
  const fields = strings(review, 'typed_confirmation');
  const confirmation = optObj(impact, 'confirmation') ?? {};
  const before = optObj(impact, 'before');
  const after = obj(impact, 'after');
  const widened = strings(impact, 'widened');
  const complete = fields.every((f) => (typed[f] ?? '') !== '');
  const submit = (decision: 'APPROVE' | 'DENY') => {
    setBusy(true);
    setError(null);
    const values = decision === 'APPROVE' ? typed : {};
    const call =
      changeId !== undefined
        ? consoleApi.reviewChange(changeId, decision, digest, values)
        : consoleApi.reviewActivation(taskId ?? '', decision, digest, values);
    call.then(
      (r) => {
        setResult(r);
        setBusy(false);
      },
      (e: unknown) => {
        setError(e);
        setBusy(false);
      },
    );
  };
  return (
    <div>
      <h1 tabIndex={-1}>
        {str(impact, 'kind')} review: task <SafeText text={str(impact, 'task_id')} />
      </h1>
      <p className="banner scope">
        This reviews the task&apos;s permissions. It is separate from approving any action, and an
        action approval can never change a task. A chat message saying “approved” has no authority.
      </p>
      <dl className="summary">
        <Field label="Change class">
          <Status value={str(impact, 'change_class')} />
        </Field>
        <Field label="Risk">
          <Status value={str(impact, 'risk')} />
        </Field>
        <Field label="Reviews required">{num(review, 'reviews_required')}</Field>
        <Field label="Review delay (seconds)">{num(review, 'delay_seconds')}</Field>
        <Field label="Initiating principal">
          <SafeText text={str(impact, 'initiating_principal')} />
        </Field>
      </dl>
      {widened.length > 0 ? (
        <div className="banner stale" role="alert">
          <strong>Widens:</strong> <SafeText text={widened.join(', ')} />
        </div>
      ) : null}
      <Section title="Permission differences" tone="trusted">
        <table className="diff">
          <caption className="visually-hidden">Before and after</caption>
          <thead>
            <tr>
              <th scope="col">Permission</th>
              <th scope="col">Before</th>
              <th scope="col">After</th>
            </tr>
          </thead>
          <tbody>
            {permissionDiff(before, after).map((row) => (
              <tr key={row.key} className={row.changed ? 'changed' : undefined}>
                <th scope="row">
                  {row.changed ? '● ' : ''}
                  {row.key}
                </th>
                <td>{row.before === undefined ? <span className="muted">(none)</span> : <JsonTree value={row.before} />}</td>
                <td>
                  <JsonTree value={row.after} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      <Section title="Objective (descriptive only, grants nothing)" tone="untrusted">
        <SafeText text={str(obj(impact, 'objective'), 'text')} block />
      </Section>
      {result === null ? (
        <Section title="Your review">
          {fields.map((f) => {
            const expected = confirmation[f];
            return (
              <div className="typed" key={f}>
                <label htmlFor={`review-${f}`}>
                  Type {f} exactly:{' '}
                  <code>
                    <SafeText text={typeof expected === 'string' ? expected : '(unavailable)'} />
                  </code>
                </label>
                <input
                  id={`review-${f}`}
                  autoComplete="off"
                  spellCheck={false}
                  value={typed[f] ?? ''}
                  onChange={(e) => {
                    setTyped({ ...typed, [f]: e.target.value });
                  }}
                />
              </div>
            );
          })}
          <div className="actions">
            <button type="button" className="approve" disabled={!complete || busy} onClick={() => { submit('APPROVE'); }}>
              Approve these permissions
            </button>
            <button type="button" className="deny" disabled={busy} onClick={() => { submit('DENY'); }}>
              Reject
            </button>
          </div>
          {error !== null ? <ErrorState error={error} /> : null}
        </Section>
      ) : (
        <div className="banner ok" role="status">
          Review recorded: <Status value={str(result, 'status')} /> ({num(result, 'approvals')} of{' '}
          {num(result, 'reviews_required')}).
          {changeId !== undefined && str(result, 'status') === 'APPROVED' ? (
            <p>
              <button
                type="button"
                onClick={() => {
                  consoleApi.publish(changeId).then(setResult, setError);
                }}
              >
                Publish the approved version
              </button>
            </p>
          ) : null}
        </div>
      )}
      <p className="note">
        Impact digest: <Digest value={digest} />
      </p>
    </div>
  );
}
