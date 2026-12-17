import { useId, useState } from 'react';
import {
  ACTION_STATES,
  describeAge,
  groupViews,
  isActionState,
  isStale,
  PAGE_LIMIT,
  readAttention,
  updatedAt,
  type GroupView,
} from '../actions/attention';
import { consoleApi } from '../api/console';
import type { JsonObject } from '../api/http';
import { bool, num, obj, objects, optObj, optStr, str } from '../api/json';
import { useNow } from '../approvals/queue';
import { Digest, Field, JsonTree, Section, Status } from '../components/Fields';
import { RouteLink } from '../components/RouteLink';
import { SafeText } from '../components/SafeText';
import { Empty, ErrorState, Loading, useLoad, useLoadValue } from '../components/States';
import { go } from '../router';

function ActionRows({
  actions,
  now,
  caption,
  flag,
}: {
  actions: readonly JsonObject[];
  now: number;
  caption: string;
  flag?: (a: JsonObject) => boolean;
}) {
  return (
    <table className="list">
      <caption className="visually-hidden">{caption}</caption>
      <thead>
        <tr>
          <th scope="col">Action</th>
          <th scope="col">Operation</th>
          <th scope="col">State</th>
          <th scope="col">Task</th>
          <th scope="col">Last change</th>
        </tr>
      </thead>
      <tbody>
        {actions.map((a) => {
          const id = str(a, 'action_id');
          const task = optStr(a, 'task_id');
          const at = updatedAt(a);
          return (
            <tr key={id}>
              <td>
                <RouteLink area="actions" id={id}>
                  <SafeText text={id} />
                </RouteLink>
              </td>
              <td>
                <SafeText text={str(a, 'operation')} />
              </td>
              <td>
                <Status value={str(a, 'state')} />
              </td>
              <td>
                {task !== undefined ? (
                  <RouteLink area="tasks" id={task}>
                    <SafeText text={task} />
                  </RouteLink>
                ) : (
                  <span className="muted">none</span>
                )}
              </td>
              <td>
                <span className={flag?.(a) === true ? 'warn' : undefined}>{describeAge(at, now)}</span>
                <br />
                <span className="muted">
                  <SafeText text={optStr(a, 'updated_at') ?? ''} />
                </span>
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function minutes(ms: number): string {
  return `${Math.round(ms / 60_000)} min`;
}

function AttentionGroup({ view, now }: { view: GroupView; now: number }) {
  const { group, actions, stale, truncated, failed } = view;
  const headingId = useId();
  const flagged = (a: JsonObject) => isStale(group, a, now);
  return (
    <section className={`attention-group ${group.id}`} aria-labelledby={headingId}>
      <h3 id={headingId}>
        {group.title}: {actions.length}
        {truncated ? '+' : ''}
        {group.staleAfterMs !== null && stale > 0 ? (
          <span className="warn">
            {' '}
            · {stale} with no change for over {minutes(group.staleAfterMs)}
          </span>
        ) : null}
      </h3>
      <p className="note">{group.explanation}</p>
      {failed.length > 0 ? (
        <p className="warn" role="alert">
          Could not check {failed.join(', ')}. This group may be incomplete.
        </p>
      ) : null}
      {truncated ? (
        <p className="warn">
          At least one state here has more actions than the server returns at once; only the most
          recently changed are shown, so older ones are missing.{' '}
          {group.states.map((s) => (
            // eslint-disable-next-line no-restricted-syntax -- static in-console fragment from a known state
            <a key={s} href={`#/actions?state=${s}`} className="filter-link">
              {s}
            </a>
          ))}
        </p>
      ) : null}
      {actions.length > 0 ? (
        <ActionRows actions={actions} now={now} caption={`${group.title}, oldest first`} flag={flagged} />
      ) : null}
    </section>
  );
}

/**
 * Every action that has not reached a final state, grouped by what it is waiting for and listed
 * oldest first. Nothing here acts on an action; it only shows where to look.
 */
function NeedsAttention({ round }: { round: number }) {
  const [loaded] = useLoadValue(
    async () => ({ reads: await readAttention(), at: Date.now() }),
    `attention:${round}`,
  );
  const now = useNow();
  return (
    <Section title="Needs attention">
      {loaded.state === 'loading' ? <Loading what="actions that need attention" /> : null}
      {loaded.state === 'ready'
        ? (() => {
            const views = groupViews(loaded.value.reads, now);
            const failed = views.some((v) => v.failed.length > 0);
            const open = views.filter((v) => v.actions.length > 0 || v.failed.length > 0);
            const total = views.reduce((n, v) => n + v.actions.length, 0);
            return (
              <>
                <p role="status">
                  {failed
                    ? 'Some states could not be checked; the view below is incomplete.'
                    : total === 0
                      ? 'Nothing is in progress or unresolved: every action has reached a final state.'
                      : `${total} action${total === 1 ? '' : 's'} not yet in a final state.`}{' '}
                  <span className="muted">Checked {new Date(loaded.value.at).toLocaleTimeString()}.</span>
                </p>
                {open.map((v) => (
                  <AttentionGroup key={v.group.id} view={v} now={now} />
                ))}
              </>
            );
          })()
        : null}
    </Section>
  );
}

function StateFilter({ state }: { state: string | undefined }) {
  const id = useId();
  return (
    <div className="queue-bar">
      <label htmlFor={id}>Show actions in state</label>
      <select
        id={id}
        value={state ?? ''}
        onChange={(e) => {
          go(e.target.value === '' ? '#/actions' : `#/actions?state=${e.target.value}`);
        }}
      >
        <option value="">All states (most recent)</option>
        {ACTION_STATES.map((s) => (
          <option key={s} value={s}>
            {s}
          </option>
        ))}
      </select>
    </div>
  );
}

export function ActionList({ state }: { state?: string | undefined }) {
  const known = state === undefined || isActionState(state);
  // One refresh reloads everything on the page together, so the panel and the list never disagree.
  const [round, setRound] = useState(0);
  const reload = () => {
    setRound((r) => r + 1);
  };
  const [loaded] = useLoad(
    () => (known ? consoleApi.actions(state) : Promise.reject(new Error('UNKNOWN_STATE_FILTER'))),
    `actions:${state ?? ''}:${round}`,
  );
  const now = useNow();
  let body: React.ReactNode;
  if (!known) {
    body = (
      <p className="state error" role="alert">
        There is no action state named <SafeText text={state} />.{' '}
        <a href="#/actions">Show all actions</a>
      </p>
    );
  } else if (loaded.state === 'loading') {
    body = <Loading what="actions" />;
  } else if (loaded.state === 'error') {
    body = <ErrorState error={loaded.error} onRetry={reload} />;
  } else {
    let actions: JsonObject[] | null;
    try {
      actions = objects(loaded.data, 'actions');
    } catch (e) {
      actions = null;
      body = <ErrorState error={e} onRetry={reload} />;
    }
    if (actions !== null) {
      body =
        actions.length === 0 ? (
          <Empty>{state === undefined ? 'No actions yet.' : `No actions are in state ${state}.`}</Empty>
        ) : (
          <>
            {actions.length >= PAGE_LIMIT ? (
              <p className="note">
                Showing the {PAGE_LIMIT} most recently changed; older actions are not shown.
              </p>
            ) : null}
            <ActionRows
              actions={actions}
              now={now}
              caption={state === undefined ? 'Recent actions' : `Actions in state ${state}`}
            />
          </>
        );
    }
  }
  return (
    <div>
      <h1>Actions</h1>
      <button type="button" onClick={reload}>
        Refresh
      </button>
      {state === undefined ? <NeedsAttention round={round} /> : null}
      <Section title={state === undefined ? 'Recent actions' : `Actions in state ${state}`}>
        <StateFilter state={known ? state : undefined} />
        {body}
      </Section>
    </div>
  );
}

export function ActionDetail({ id }: { id: string }) {
  const [loaded, reload] = useLoad(() => consoleApi.action(id), `action:${id}`);
  if (loaded.state === 'loading') return <Loading what="the action" />;
  if (loaded.state === 'error') return <ErrorState error={loaded.error} onRetry={reload} />;
  const a = loaded.data;
  const reservation = optObj(a, 'reservation');
  const effect = optObj(a, 'effect');
  const policy = optObj(a, 'policy');
  const binding = optObj(a, 'task_binding');
  const timeline = objects(a, 'timeline');
  const evidence = obj(a, 'evidence');
  return (
    <div>
      <h1 tabIndex={-1}>
        Action <SafeText text={id} />
      </h1>
      <dl className="summary">
        <Field label="Operation">
          <SafeText text={str(a, 'operation')} />
        </Field>
        <Field label="State">
          <Status value={str(a, 'state')} />
        </Field>
        <Field label="Response release">
          <Status value={str(a, 'release_status')} />
        </Field>
      </dl>
      {bool(a, 'hard_denied') ? (
        <div className="banner denied" role="alert">
          <strong>Denied.</strong> A denial is final. FuzeGate has no override for it, in this
          console or any API. If the denial is wrong, change the policy or the task through their
          own reviewed processes and have the agent propose again.
        </div>
      ) : null}
      {str(a, 'state') === 'UNKNOWN' ? (
        <div className="banner stale" role="alert">
          <strong>Outcome UNKNOWN.</strong> The effect may or may not have happened. Its
          reservation stays held until reconciliation establishes the outcome; it is never resent.
        </div>
      ) : null}
      <Section title="Timeline (durable state transitions)">
        {timeline.length === 0 ? (
          <Empty>No transitions recorded.</Empty>
        ) : (
          <ol className="timeline">
            {timeline.map((t) => (
              <li key={num(t, 'seq')}>
                <SafeText text={str(t, 'occurred_at')} /> — <Status value={str(t, 'from_state')} />{' '}
                → <Status value={str(t, 'to_state')} /> by <SafeText text={str(t, 'actor')} /> (
                <SafeText text={str(t, 'reason_code')} />)
              </li>
            ))}
          </ol>
        )}
      </Section>
      {binding !== undefined ? (
        <Section title="Task binding">
          <dl>
            <Field label="Task">
              <RouteLink area="tasks" id={str(binding, 'task_id')}>
                <SafeText text={str(binding, 'task_id')} />
              </RouteLink>
            </Field>
            <Field label="Contract version">{num(binding, 'contract_version')}</Field>
            <Field label="Lifecycle generation">{num(binding, 'lifecycle_generation')}</Field>
            <Field label="Current task">
              <JsonTree value={a['task']} label="Current task state" />
            </Field>
          </dl>
        </Section>
      ) : null}
      <Section title="Budget reservation">
        {reservation === undefined ? (
          <Empty>No reservation was made for this action.</Empty>
        ) : (
          <dl>
            <Field label="Reservation">
              <SafeText text={str(reservation, 'reservation_id')} />
            </Field>
            <Field label="State">
              <Status value={str(reservation, 'state')} />
            </Field>
            <Field label="Expires">
              <SafeText text={str(reservation, 'expires_at')} />
            </Field>
            <Field label="Reserved quantities">
              <JsonTree value={reservation['body']} label="Reservation" />
            </Field>
          </dl>
        )}
      </Section>
      <Section title="Recorded effect">
        {effect === undefined ? (
          <Empty>No effect is recorded for this action.</Empty>
        ) : (
          <JsonTree value={effect} label="Effect" />
        )}
      </Section>
      <Section title="Policy">
        {policy === undefined ? (
          <Empty>
            No policy reference is available to the console for this action (it is in the evidence
            journal).
          </Empty>
        ) : (
          <JsonTree value={policy} label="Policy" />
        )}
      </Section>
      <Section title="Approvals">
        {objects(a, 'approvals').length === 0 ? (
          <Empty>No approval requests.</Empty>
        ) : (
          <ul>
            {objects(a, 'approvals').map((p) => (
              <li key={str(p, 'approval_id')}>
                <RouteLink area="approvals" id={str(p, 'approval_id')}>
                  <SafeText text={str(p, 'approval_id')} />
                </RouteLink>{' '}
                <Status value={str(p, 'status')} />
                {optStr(p, 'status_reason') !== undefined ? (
                  <>
                    {' '}
                    (<SafeText text={optStr(p, 'status_reason') ?? ''} />)
                  </>
                ) : null}{' '}
                — tier <SafeText text={str(p, 'tier')} />
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title="Execution attempts">
        <JsonTree value={a['attempts']} label="Execution attempts" />
      </Section>
      <Section title="Evidence references">
        <p className="note">
          <SafeText text={str(evidence, 'note')} />
        </p>
        <ul>
          {objects(evidence, 'references').map((r, i) => (
            <li key={i}>
              <SafeText text={str(r, 'kind')} />: <Digest value={str(r, 'digest')} />
            </li>
          ))}
        </ul>
      </Section>
    </div>
  );
}
