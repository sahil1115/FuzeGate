import { Fragment } from 'react';
import { describeAge, updatedAt } from '../actions/attention';
import { clockOf, sharedDay, stepsOf, storyOf, type Tone } from '../actions/story';
import type { Json, JsonObject } from '../api/http';
import { isObject, objects, optObj, optStr } from '../api/json';
import { budgetRows, readTaskBudget } from '../api/taskBudget';
import { moneyText } from '../api/taskScope';
import { Digest, Field, JsonTree, Section, Status } from '../components/Fields';
import { RouteLink } from '../components/RouteLink';
import { SafeText } from '../components/SafeText';
import { Empty } from '../components/States';
import { BudgetTile, Facts, Inline } from './TaskScope';

/**
 * The action page, read as a case file: what state it is in and what that means, what is at
 * stake, how it got here, and the task it is bound to. Every value is inert text; a field these
 * views do not model is shown as it is, never dropped.
 */

function text(o: JsonObject, k: string): string | undefined {
  const v = o[k];
  return typeof v === 'string' ? v : typeof v === 'number' ? String(v) : undefined;
}

/** A code such as TO_AWAITING_APPROVAL that may wrap after an underscore, never mid-word. */
function Code({ value }: { value: string }) {
  return (
    <>
      {value.split('_').map((part, i) => (
        <Fragment key={i}>
          {i > 0 ? (
            <>
              _<wbr />
            </>
          ) : null}
          <SafeText text={part} />
        </Fragment>
      ))}
    </>
  );
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

export function toneOf(a: JsonObject): Tone {
  return a['hard_denied'] === true ? 'denied' : storyOf(optStr(a, 'state') ?? '').tone;
}

/** The state in plain words, and the one next step this console can offer: a link, never an act. */
export function ActionHero({ a, id }: { a: JsonObject; id: string }) {
  const state = optStr(a, 'state') ?? 'unreadable';
  const story = storyOf(state);
  const tone = toneOf(a);
  const task = optStr(optObj(a, 'task_binding') ?? {}, 'task_id');
  const pending = objects(a, 'approvals').filter((p) => p['status'] === 'PENDING');
  const review = pending[0] !== undefined ? optStr(pending[0], 'approval_id') : undefined;
  return (
    <header className={`case-hero tone-${tone}`}>
      <p className="eyebrow">
        Action · <SafeText text={optStr(a, 'operation') ?? 'operation unreadable'} />
      </p>
      <h1 tabIndex={-1}>
        Action <SafeText text={id} />
      </h1>
      {a['hard_denied'] === true ? (
        <div className="verdict" role="alert">
          <strong>Denied.</strong> A denial is final. FuzeGate has no override for it, in this
          console or any API. If the denial is wrong, change the policy or the task through their
          own reviewed processes and have the agent propose again.
        </div>
      ) : state === 'UNKNOWN' ? (
        <div className="verdict" role="alert">
          <strong>Outcome UNKNOWN.</strong> The effect may or may not have happened. Its
          reservation stays held until reconciliation establishes the outcome; it is never resent.
        </div>
      ) : (
        <div className="verdict">
          <strong>{story.title}.</strong> {story.meaning}
        </div>
      )}
      <ul className="chips" aria-label="Action facts">
        <li className="chip">
          State <Status value={state} />
        </li>
        <li className="chip">
          Response release <Status value={optStr(a, 'release_status') ?? 'unreadable'} />
        </li>
        {task !== undefined ? (
          <li className="chip">
            Task{' '}
            <RouteLink area="tasks" id={task}>
              <SafeText text={task} />
            </RouteLink>
          </li>
        ) : null}
      </ul>
      {review !== undefined || task !== undefined ? (
        <div className="case-next">
          {review !== undefined ? (
            <p className="cta-row">
              <RouteLink area="approvals" id={review}>
                Review approval <SafeText text={review} />
              </RouteLink>
            </p>
          ) : null}
          <p className="case-links">
            {task !== undefined ? (
              <RouteLink area="tasks" id={task}>
                Open task <SafeText text={task} />
              </RouteLink>
            ) : null}
            {state === 'UNKNOWN' ? <a href="#/actions?state=UNKNOWN">Every UNKNOWN outcome</a> : null}
          </p>
        </div>
      ) : null}
    </header>
  );
}

/** Four facts at a glance. A missing or unreadable value says so; it is never shown as safe. */
export function ActionGlance({ a, now }: { a: JsonObject; now: number }) {
  const effect = optObj(a, 'effect');
  const reservation = optObj(a, 'reservation');
  const effectStatus = effect !== undefined ? optStr(effect, 'status') : undefined;
  const effectMoney = effect !== undefined ? moneyText(effect['amount']) : null;
  const body = reservation?.['body'];
  const heldMoney = isObject(body) ? moneyText(body['amount']) : null;
  const created = typeof a['created_at'] === 'string' ? Date.parse(a['created_at']) : Number.NaN;
  const approvals = objects(a, 'approvals');
  const pending = approvals.filter((p) => p['status'] === 'PENDING').length;
  const attempts = a['attempts'];
  const lastAttempt = Array.isArray(attempts) ? attempts.at(-1) : undefined;
  const stakeAlarm = effectStatus !== undefined && /UNKNOWN/.test(effectStatus);
  const final = a['hard_denied'] === true || storyOf(optStr(a, 'state') ?? '').final;
  const stake = effectMoney ?? heldMoney;
  return (
    <ul className="stats glance" aria-label="Action at a glance">
      <li className={stakeAlarm ? 'stat alarm' : stake !== null ? 'stat lead' : 'stat'}>
        <span className="stat-label">At stake</span>
        <span className="stat-value">
          {stake ??
            (effect !== undefined
              ? plural(typeof effect['records'] === 'number' ? effect['records'] : 0, 'record')
              : final
                ? 'Nothing'
                : 'Nothing yet')}
        </span>
        <span className="stat-note">
          {effect !== undefined ? (
            <>
              Recorded effect <Status value={effectStatus ?? 'unreadable'} />
              {effect['irreversible'] === true ? ' · irreversible' : ''}
            </>
          ) : reservation !== undefined ? (
            'Held by its budget reservation; no effect is recorded'
          ) : (
            'No effect or budget hold is recorded'
          )}
        </span>
      </li>
      <li className="stat">
        <span className="stat-label">Last change</span>
        <span className="stat-value">{describeAge(updatedAt(a), now)}</span>
        <span className="stat-note">
          {Number.isNaN(created) ? 'start time unreadable' : `proposed ${describeAge(created, now)}`}
        </span>
      </li>
      <li className={pending > 0 ? 'stat waiting' : 'stat'}>
        <span className="stat-label">Approvals</span>
        <span className="stat-value">
          {approvals.length === 0 ? 'None' : pending > 0 ? `${pending} pending` : approvals.length}
        </span>
        <span className="stat-note">
          {approvals.length === 0
            ? 'No approval was requested'
            : pending > 0
              ? 'A human decision is needed before anything is sent'
              : approvals.map((p) => optStr(p, 'status') ?? 'unreadable').join(' · ')}
        </span>
      </li>
      <li className={Array.isArray(attempts) ? 'stat' : 'stat alarm'}>
        <span className="stat-label">Execution attempts</span>
        <span className="stat-value">{Array.isArray(attempts) ? attempts.length : 'unreadable'}</span>
        <span className="stat-note">
          {!Array.isArray(attempts) ? (
            'Not available'
          ) : isObject(lastAttempt) && optStr(lastAttempt, 'executor_id') !== undefined ? (
            <>
              Last claimed by <SafeText text={optStr(lastAttempt, 'executor_id') ?? ''} />
            </>
          ) : attempts.length === 0 ? (
            'No executor has claimed it'
          ) : (
            'See the attempts below'
          )}
        </span>
      </li>
    </ul>
  );
}

/** The durable transitions as a row of steps, ending with what the state machine allows next. */
export function Journey({ a }: { a: JsonObject }) {
  const steps = stepsOf(a['timeline'], optStr(a, 'created_at'));
  if (steps === null) return <JsonTree value={a['timeline']} label="Timeline" />;
  if (steps.length === 0) return <Empty>No transitions recorded.</Empty>;
  const state = optStr(a, 'state') ?? '';
  const story = storyOf(state);
  const day = sharedDay(steps);
  const last = steps.length - 1;
  return (
    <>
      <p className="note">
        Times are UTC{day !== undefined ? <>, <SafeText text={day} /></> : null}. The first step is
        when the action was proposed.
      </p>
      <div className="journey-scroll" role="region" aria-label="State transitions, scrollable" tabIndex={0}>
        <ol className={`journey tone-${toneOf(a)}`} aria-label="State transitions">
          {steps.map((s, i) => (
            <li key={i} className={i === last ? 'step current' : 'step'} aria-current={i === last ? 'step' : undefined}>
              <span className="step-state">
                <Status value={s.state} />
              </span>
              <span className="step-when">
                {s.at !== undefined ? <SafeText text={clockOf(s.at, day)} /> : 'time not recorded'}
              </span>
              {s.actor !== undefined ? (
                <span className="step-by">
                  by <SafeText text={s.actor} />
                </span>
              ) : null}
              {s.reason !== undefined ? (
                <code className="step-reason">
                  <Code value={s.reason} />
                </code>
              ) : null}
              {s.from !== undefined ? (
                <span className="step-gap warn">
                  recorded from <Status value={s.from} />
                </span>
              ) : null}
              <Facts o={s.extra} />
            </li>
          ))}
          {!story.final && story.next !== undefined ? (
            <li className="step next">
              <span className="step-state">Not final yet</span>
              <span className="step-by">
                Next: <SafeText text={story.next} />
              </span>
            </li>
          ) : null}
        </ol>
      </div>
    </>
  );
}

const EFFECT_FIELDS = ['status', 'amount', 'effect_class', 'records', 'irreversible', 'destination_id', 'recorded_at', 'resolved_at'];

function Optional({ o, k, label }: { o: JsonObject; k: string; label: string }) {
  if (!(k in o)) return null;
  return (
    <Field label={label}>
      <Inline value={o[k]} />
    </Field>
  );
}

export function EffectFacts({ effect }: { effect: JsonObject }) {
  const amount = moneyText(effect['amount']);
  return (
    <>
      <dl className="fact-grid">
        <Field label="Status">
          <Status value={optStr(effect, 'status') ?? 'unreadable'} />
        </Field>
        {amount !== null ? (
          <Field label="Amount">
            <span className="fact-big">{amount}</span>
          </Field>
        ) : (
          <Optional o={effect} k="amount" label="Amount" />
        )}
        <Optional o={effect} k="effect_class" label="Effect class" />
        <Optional o={effect} k="records" label="Records" />
        {typeof effect['irreversible'] === 'boolean' ? (
          <Field label="Irreversible">{effect['irreversible'] ? 'Yes, it cannot be undone' : 'No'}</Field>
        ) : (
          <Optional o={effect} k="irreversible" label="Irreversible" />
        )}
        <Optional o={effect} k="destination_id" label="Destination" />
        <Optional o={effect} k="recorded_at" label="Recorded at" />
        <Optional o={effect} k="resolved_at" label="Resolved at" />
      </dl>
      <Facts o={effect} skip={EFFECT_FIELDS} />
    </>
  );
}

const RESERVATION_FIELDS = ['reservation_id', 'state', 'expires_at', 'body'];

export function ReservationFacts({ reservation }: { reservation: JsonObject }) {
  const body: Json | undefined = reservation['body'];
  const amount = isObject(body) ? moneyText(body['amount']) : null;
  const rest = isObject(body) && amount !== null ? Object.fromEntries(Object.entries(body).filter(([k]) => k !== 'amount')) : null;
  return (
    <>
      <dl className="fact-grid">
        <Field label="State">
          <Status value={optStr(reservation, 'state') ?? 'unreadable'} />
        </Field>
        {amount !== null ? (
          <Field label="Amount reserved">
            <span className="fact-big">{amount}</span>
          </Field>
        ) : null}
        <Optional o={reservation} k="reservation_id" label="Reservation" />
        <Optional o={reservation} k="expires_at" label="Expires" />
        {rest === null ? (
          <Field label="Reserved quantities">
            <JsonTree value={body} label="Reservation" />
          </Field>
        ) : Object.keys(rest).length > 0 ? (
          <Field label="Other reserved quantities">
            <Facts o={rest} />
          </Field>
        ) : null}
      </dl>
      <Facts o={reservation} skip={RESERVATION_FIELDS} />
    </>
  );
}

const APPROVAL_FIELDS = ['approval_id', 'status', 'status_reason', 'tier', 'approvals_required', 'created_at', 'expires_at'];

export function ApprovalCards({ approvals }: { approvals: readonly JsonObject[] }) {
  if (approvals.length === 0) return <Empty>No approval requests.</Empty>;
  return (
    <ul className="approval-cards">
      {approvals.map((p, i) => {
        const id = optStr(p, 'approval_id');
        const status = optStr(p, 'status') ?? 'unreadable';
        const required = p['approvals_required'];
        return (
          <li key={id ?? i} className={status === 'PENDING' ? 'pending' : undefined}>
            <span className="approval-head">
              {id !== undefined ? (
                <RouteLink area="approvals" id={id}>
                  <SafeText text={id} />
                </RouteLink>
              ) : (
                <span className="muted">id unreadable</span>
              )}{' '}
              <Status value={status} />
              {optStr(p, 'status_reason') !== undefined ? (
                <>
                  {' '}
                  (<SafeText text={optStr(p, 'status_reason') ?? ''} />)
                </>
              ) : null}
            </span>
            <span className="approval-meta">
              — tier <SafeText text={optStr(p, 'tier') ?? 'unreadable'} />
              {typeof required === 'number' ? ` · needs ${plural(required, 'approval')}` : ''}
              {optStr(p, 'created_at') !== undefined ? (
                <>
                  {' '}
                  · requested <SafeText text={optStr(p, 'created_at') ?? ''} />
                </>
              ) : null}
              {optStr(p, 'expires_at') !== undefined ? (
                <>
                  {' '}
                  · expires <SafeText text={optStr(p, 'expires_at') ?? ''} />
                </>
              ) : null}
            </span>
            <Facts o={p} skip={APPROVAL_FIELDS} />
          </li>
        );
      })}
    </ul>
  );
}

const ATTEMPT_FIELDS = ['attempt_number', 'executor_id', 'claimed_at'];

export function Attempts({ attempts }: { attempts: Json | undefined }) {
  if (!Array.isArray(attempts)) return <JsonTree value={attempts} label="Execution attempts" />;
  if (attempts.length === 0) return <Empty>No executor has claimed this action.</Empty>;
  const rows = attempts.filter(isObject);
  const plain = rows.length === attempts.length && rows.every((r) => Object.keys(r).every((k) => ATTEMPT_FIELDS.includes(k)));
  if (!plain) return <JsonTree value={attempts} label="Execution attempts" />;
  return (
    <table className="list">
      <caption className="visually-hidden">Execution attempts</caption>
      <thead>
        <tr>
          <th scope="col">Attempt</th>
          <th scope="col">Executor</th>
          <th scope="col">Claimed at</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i}>
            <td>
              <SafeText text={text(r, 'attempt_number') ?? '?'} />
            </td>
            <td>
              <SafeText text={text(r, 'executor_id') ?? 'unreadable'} />
            </td>
            <td>
              <SafeText text={text(r, 'claimed_at') ?? 'unreadable'} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const BINDING_FIELDS = ['task_id', 'contract_version', 'lifecycle_generation', 'contract_digest'];
const TASK_FIELDS = [
  'task_id',
  'available',
  'lifecycle_state',
  'lifecycle_generation',
  'contract_version',
  'accepts_new_effects',
  'queued',
  'committed_unsent',
  'in_flight',
  'unknown',
  'established',
  'held_reservations',
  'reconciliation_status',
  'budget',
];
const COUNTS: [string, string][] = [
  ['queued', 'Queued'],
  ['committed_unsent', 'Committed, unsent'],
  ['in_flight', 'In flight'],
  ['unknown', 'UNKNOWN'],
  ['established', 'Established'],
  ['held_reservations', 'Held reservations'],
];

/**
 * The task the action is bound to, as the action recorded it and as the task is now. Observation
 * only: the broker checks the current task again; nothing here permits anything.
 */
export function TaskBinding({ binding, task }: { binding: JsonObject; task: Json | undefined }) {
  const id = optStr(binding, 'task_id');
  const boundVersion = text(binding, 'contract_version');
  const boundGeneration = text(binding, 'lifecycle_generation');
  const digest = optStr(binding, 'contract_digest');
  // Only a task status the server says is available is read; anything else is "not available".
  const now = isObject(task) && task['available'] === true ? task : undefined;
  const nowVersion = now !== undefined ? text(now, 'contract_version') : undefined;
  const nowGeneration = now !== undefined ? text(now, 'lifecycle_generation') : undefined;
  const moved =
    (nowVersion !== undefined && nowVersion !== boundVersion) ||
    (nowGeneration !== undefined && nowGeneration !== boundGeneration);
  const budget = now !== undefined ? readTaskBudget(now['budget']) : null;
  const rows = budget === null ? [] : budgetRows(budget);
  const lifecycle = now !== undefined ? optStr(now, 'lifecycle_state') : undefined;
  return (
    <Section title="Task binding">
      <p className="bound-task">
        {id !== undefined ? (
          <RouteLink area="tasks" id={id}>
            <SafeText text={id} />
          </RouteLink>
        ) : (
          <span className="muted">Task id unreadable</span>
        )}
      </p>
      <dl className="fact-grid compact">
        <Field label="Bound to contract version">
          <SafeText text={boundVersion ?? 'unreadable'} />
        </Field>
        <Field label="Bound at lifecycle generation">
          <SafeText text={boundGeneration ?? 'unreadable'} />
        </Field>
        {digest !== undefined ? (
          <Field label="Contract digest">
            <Digest value={digest} />
          </Field>
        ) : null}
      </dl>
      <Facts o={binding} skip={BINDING_FIELDS} />
      <h3 className="rail-heading">The task now</h3>
      {now === undefined ? (
        <p className="warn">The task's current status is not available. This does not mean it is active.</p>
      ) : (
        <>
          <ul className="chips" aria-label="Task now">
            {lifecycle !== undefined ? (
              <li className={`chip life ${lifecycle.toLowerCase()}`}>
                Lifecycle <Status value={lifecycle} />
              </li>
            ) : null}
            <li className={now['accepts_new_effects'] === true ? 'chip' : 'chip alarm'}>
              {now['accepts_new_effects'] === true ? 'Accepts new effects' : 'Accepts no new effects'}
            </li>
          </ul>
          {moved ? (
            <p className="note warn">
              The task has changed since this action was bound: it is now at contract version{' '}
              <SafeText text={nowVersion ?? '?'} />, lifecycle generation <SafeText text={nowGeneration ?? '?'} />.
            </p>
          ) : null}
          <ul className="stats mini" aria-label="Task budget">
            {budget === null ? (
              <li className="stat alarm">
                <span className="stat-label">Budget left</span>
                <span className="stat-value">Not available</span>
                <span className="stat-note">This does not mean budget is left.</span>
              </li>
            ) : (
              <>
                <BudgetTile r={rows.find((r) => r.key === 'money')} label="Money left" lead={false} />
                <BudgetTile r={rows.find((r) => r.key === 'effects')} label="Effects left" lead={false} />
              </>
            )}
          </ul>
          <dl className="counts" aria-label="Task effects now">
            {COUNTS.map(([k, label]) => (
              <div key={k} className={k === 'unknown' && typeof now[k] === 'number' && now[k] > 0 ? 'count alarm' : 'count'}>
                <dt>{label}</dt>
                <dd>
                  <SafeText text={text(now, k) ?? 'unreadable'} />
                </dd>
              </div>
            ))}
          </dl>
          <p className="reconciliation">
            Reconciliation <Status value={optStr(now, 'reconciliation_status') ?? 'unreadable'} />
          </p>
          <Facts o={now} skip={TASK_FIELDS} />
        </>
      )}
      <details className="raw-record">
        <summary>Full task status, as read</summary>
        <JsonTree value={task} label="Current task state" />
      </details>
    </Section>
  );
}
