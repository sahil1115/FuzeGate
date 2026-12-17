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
import { obj, objects, optObj, optStr, str } from '../api/json';
import { useNow } from '../approvals/queue';
import { Digest, JsonTree, Section, Status } from '../components/Fields';
import { RouteLink } from '../components/RouteLink';
import { SafeText } from '../components/SafeText';
import { Empty, ErrorState, Loading, useLoad, useLoadValue } from '../components/States';
import { go } from '../router';
import {
  ActionGlance,
  ActionHero,
  ApprovalCards,
  Attempts,
  EffectFacts,
  Journey,
  ReservationFacts,
  TaskBinding,
} from './ActionCase';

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
  const now = useNow(30_000);
  if (loaded.state === 'loading') return <Loading what="the action" />;
  if (loaded.state === 'error') return <ErrorState error={loaded.error} onRetry={reload} />;
  const a = loaded.data;
  const reservation = optObj(a, 'reservation');
  const effect = optObj(a, 'effect');
  const policy = optObj(a, 'policy');
  const binding = optObj(a, 'task_binding');
  const evidence = obj(a, 'evidence');
  return (
    <div className="workspace-page action-page">
      <ActionHero a={a} id={id} />
      <ActionGlance a={a} now={now} />
      <Section title="Timeline (durable state transitions)">
        <Journey a={a} />
      </Section>
      <div className={binding !== undefined ? 'case-layout' : 'case-layout single'}>
        <div className="case-main">
          <div className="case-pair">
            <Section title="Recorded effect">
              {effect === undefined ? (
                <Empty>No effect is recorded for this action.</Empty>
              ) : (
                <EffectFacts effect={effect} />
              )}
            </Section>
            <Section title="Budget reservation">
              {reservation === undefined ? (
                <Empty>No reservation was made for this action.</Empty>
              ) : (
                <ReservationFacts reservation={reservation} />
              )}
            </Section>
          </div>
          <Section title="Approvals">
            <ApprovalCards approvals={objects(a, 'approvals')} />
          </Section>
          <Section title="Execution attempts">
            <Attempts attempts={a['attempts']} />
          </Section>
          <Section title="Policy">
            {policy === undefined ? (
              <Empty>
                No policy reference is available to the console for this action (it is in the
                evidence journal).
              </Empty>
            ) : (
              <JsonTree value={policy} label="Policy" />
            )}
          </Section>
          <Section title="Evidence references">
            <p className="note">
              <SafeText text={str(evidence, 'note')} />
            </p>
            <ul className="evidence-refs">
              {objects(evidence, 'references').map((r, i) => (
                <li key={i}>
                  <span className="evidence-kind">
                    <SafeText text={str(r, 'kind')} />
                  </span>{' '}
                  <Digest value={str(r, 'digest')} />
                </li>
              ))}
            </ul>
          </Section>
        </div>
        {binding !== undefined ? (
          <div className="case-rail">
            <TaskBinding binding={binding} task={a['task']} />
          </div>
        ) : null}
      </div>
    </div>
  );
}
