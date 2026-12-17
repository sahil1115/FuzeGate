import type { Json, JsonObject } from '../api/http';
import { isObject } from '../api/json';
import { budgetRows, formatAmount, readTaskBudget, type BudgetRow } from '../api/taskBudget';
import {
  ceilingLabel,
  formatSeconds,
  moneyText,
  otherContractFields,
  scopeHeadline,
  validityOf,
} from '../api/taskScope';
import { JsonTree, Section, Status } from '../components/Fields';
import { SafeText } from '../components/SafeText';
import { Empty } from '../components/States';

/**
 * The task page's readable views. Every value is inert text. A shape these views do not expect is
 * shown verbatim (never dropped), and the full stored record is always one click away.
 */

function isScalar(v: Json): v is string | number | boolean | null {
  return v === null || typeof v !== 'object';
}

/** A value on one line: words, lists of words, or nested facts; deeper structure as a tree. */
export function Inline({ value }: { value: Json | undefined }) {
  if (value === undefined) return null;
  if (value === null) return <SafeText text="null" />;
  if (typeof value === 'string') return <Status value={value} />;
  if (typeof value !== 'object') return <SafeText text={String(value)} />;
  if (Array.isArray(value)) {
    if (value.length === 0) return <span className="muted">none</span>;
    const scalars = value.filter(isScalar);
    if (scalars.length === value.length) return <SafeText text={scalars.map((v) => String(v)).join(', ')} />;
    return <JsonTree value={value} />;
  }
  return <Facts o={value} />;
}

/** Every key of an object as "key value" pairs, except those already shown. */
export function Facts({ o, skip = [] }: { o: JsonObject; skip?: readonly string[] }) {
  const entries = Object.entries(o).filter(([k]) => !skip.includes(k));
  if (entries.length === 0) return null;
  return (
    <span className="facts">
      {entries.map(([k, v]) => (
        <span className="fact" key={k}>
          <span className="fact-key">{k}</span> <Inline value={v} />
        </span>
      ))}
    </span>
  );
}

/** A list of contract terms, each led by its main field when it has one. */
function Terms({ value, lead, label }: { value: Json | undefined; lead: string; label: string }) {
  if (!Array.isArray(value)) return <Inline value={value} />;
  if (value.length === 0) return <span className="muted">none</span>;
  return (
    <ul className="terms" aria-label={label}>
      {value.map((item, i) => {
        const head = isObject(item) ? item[lead] : undefined;
        return (
          <li key={i}>
            {isObject(item) && typeof head === 'string' ? (
              <>
                <strong>
                  <SafeText text={head} />
                </strong>{' '}
                <Facts o={item} skip={[lead]} />
              </>
            ) : (
              <Inline value={item} />
            )}
          </li>
        );
      })}
    </ul>
  );
}

function Resource({ r }: { r: Json }) {
  if (!isObject(r)) {
    return (
      <li className="token selector">
        <Inline value={r} />
      </li>
    );
  }
  const kind = typeof r['kind'] === 'string' ? r['kind'] : undefined;
  const id = r['mode'] === 'EXACT' && typeof r['resource_id'] === 'string' ? r['resource_id'] : undefined;
  const shown = [...(kind === undefined ? [] : ['kind']), ...(id === undefined ? [] : ['mode', 'resource_id'])];
  return (
    <li className={id === undefined ? 'token selector' : 'token'}>
      {kind !== undefined ? <span className="token-kind">{kind}</span> : null}
      {id !== undefined ? (
        <>
          <span className="token-id">
            <SafeText text={id} />
          </span>
          <span className="visually-hidden"> (exact)</span>
        </>
      ) : null}
      <Facts o={r} skip={shown} />
    </li>
  );
}

function Ceiling({ name, value }: { name: string; value: Json }) {
  const amount = moneyText(value);
  const shown =
    amount !== null ? (
      amount
    ) : name === 'max_duration_seconds' && typeof value === 'number' ? (
      formatSeconds(value)
    ) : (
      <Inline value={value} />
    );
  return (
    <li className="ceiling">
      <span className="ceiling-label">{ceilingLabel(name)}</span>
      <span className="ceiling-value">{shown}</span>
      <code className="ceiling-key">{name}</code>
    </li>
  );
}

function Group({ title, wide = false, children }: { title: string; wide?: boolean; children: React.ReactNode }) {
  return (
    <div className={wide ? 'scope-group wide' : 'scope-group'}>
      <h3>{title}</h3>
      {children}
    </div>
  );
}

function OperationList({ ops, label, tone }: { ops: Json | undefined; label: string; tone: 'allow' | 'deny' }) {
  if (!Array.isArray(ops) || !ops.every((o) => typeof o === 'string')) return <Inline value={ops} />;
  if (ops.length === 0) return <p className="muted ops-none">{label}: none</p>;
  return (
    <ul className={`chips ops ${tone}`} aria-label={label}>
      {ops.map((o) => (
        <li key={o} className="chip">
          <SafeText text={o} />
        </li>
      ))}
    </ul>
  );
}

/** The contract as a reviewer reads it; the stored record is shown in full below. */
export function ScopeView({ contract, now }: { contract: JsonObject; now: number }) {
  const destinations = contract['destinations'];
  const ceilings = contract['ceilings'];
  const validity = validityOf(contract, now);
  const rawValidity = contract['validity'];
  const other = otherContractFields(contract);
  return (
    <Section title="Contract (authorization boundary)" tone="trusted">
      <div className="scope-grid">
        <Group title="Operations">
          <OperationList ops={contract['allowed_operations']} label="Allowed operations" tone="allow" />
          <OperationList ops={contract['prohibited_operations']} label="Prohibited operations" tone="deny" />
        </Group>
        <Group title="Environment and destinations">
          <p className="scope-env">
            <Inline value={contract['environment']} />
          </p>
          {isObject(destinations) ? (
            <>
              <OperationList ops={destinations['allowed_destination_classes']} label="Allowed destinations" tone="allow" />
              <p className="scope-sub">
                Data-class rules: <Terms value={destinations['data_class_rules']} lead="data_class" label="Data-class rules" />
              </p>
              <Facts o={destinations} skip={['allowed_destination_classes', 'data_class_rules']} />
            </>
          ) : (
            <Inline value={destinations} />
          )}
        </Group>
        <Group title="Resources" wide>
          {Array.isArray(contract['resources']) && contract['resources'].length > 0 ? (
            <ul className="tokens" aria-label="Resources">
              {contract['resources'].map((r, i) => (
                <Resource key={i} r={r} />
              ))}
            </ul>
          ) : (
            <Inline value={contract['resources']} />
          )}
        </Group>
        <Group title="Ceilings" wide>
          {isObject(ceilings) ? (
            <ul className="ceilings" aria-label="Ceilings">
              {Object.entries(ceilings).map(([k, v]) => (
                <Ceiling key={k} name={k} value={v} />
              ))}
            </ul>
          ) : (
            <Inline value={ceilings} />
          )}
        </Group>
        <Group title="Validity and completion">
          <p className="scope-window">
            <SafeText text={validity.notBefore ?? '?'} /> <span aria-hidden="true">→</span>
            <span className="visually-hidden"> to </span> <SafeText text={validity.expiresAt ?? '?'} />
          </p>
          <p className={validity.phase === 'open' ? 'muted' : 'warn'}>{validity.text} (this computer&apos;s clock)</p>
          {isObject(rawValidity) ? <Facts o={rawValidity} skip={['not_before', 'expires_at']} /> : <Inline value={rawValidity} />}
          <p className="scope-sub">Completes when:</p>
          <Terms value={contract['completion_conditions']} lead="type" label="Completion conditions" />
        </Group>
        <Group title="Approval obligations">
          <Terms value={contract['approval_obligations']} lead="operation" label="Approval obligations" />
        </Group>
        <Group title="Who and where from" wide>
          <dl className="scope-who">
            <div className="field">
              <dt>Initiating principal</dt>
              <dd>
                <Inline value={contract['initiating_principal']} />
              </dd>
            </div>
            <div className="field">
              <dt>Workloads</dt>
              <dd>
                <Terms value={contract['workloads']} lead="workload_id" label="Workloads" />
              </dd>
            </div>
            <div className="field">
              <dt>Tenant</dt>
              <dd>
                <Inline value={contract['tenant_id']} />
              </dd>
            </div>
            <div className="field">
              <dt>Provenance</dt>
              <dd>
                <Inline value={contract['provenance']} />
              </dd>
            </div>
            <div className="field">
              <dt>Lineage</dt>
              <dd>
                <Inline value={contract['lineage']} />
              </dd>
            </div>
          </dl>
        </Group>
        {other.length > 0 ? (
          <Group title="Other contract fields" wide>
            <JsonTree value={Object.fromEntries(other)} label="Other contract fields" />
          </Group>
        ) : null}
      </div>
      <details className="raw-record">
        <summary>Full contract record, as stored</summary>
        <JsonTree value={contract} label="Full contract record" />
      </details>
    </Section>
  );
}

/** The task's scope in one sentence, from the contract's deterministic fields only. */
export function ScopeLine({ contract }: { contract: JsonObject }) {
  const h = scopeHeadline(contract);
  const ops = h.operations.length === 0 ? 'no operations' : h.operations.join(' and ');
  return (
    <p className="scope-line">
      <strong>
        <SafeText text={ops} />
      </strong>{' '}
      on <strong>{h.resources}</strong> in{' '}
      <strong>
        <SafeText text={h.environment} />
      </strong>
      {h.spend !== null ? (
        <>
          , at most <strong>{h.spend}</strong> in total
        </>
      ) : null}
      .
    </p>
  );
}

/** Used, held and UNKNOWN as one bar; decorative, the tile text carries the figures. */
function Stack({ r }: { r: BudgetRow }) {
  if (r.ceiling === null || r.ceiling === 0) return null;
  const scale = Math.max(r.ceiling, r.confirmed + r.held);
  const w = (n: number) => (Math.max(0, n) / scale) * 100;
  const known = r.held - r.unknown;
  return (
    <svg className="stack" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true" focusable="false">
      <rect className="stack-track" x="0" y="0" width="100" height="6" />
      <rect className="stack-used" x="0" y="0" width={w(r.confirmed)} height="6" />
      <rect className="stack-held" x={w(r.confirmed)} y="0" width={w(known)} height="6" />
      <rect className="stack-unknown" x={w(r.confirmed + known)} y="0" width={w(r.unknown)} height="6" />
    </svg>
  );
}

export function BudgetTile({ r, label, lead }: { r: BudgetRow | undefined; label: string; lead: boolean }) {
  if (r === undefined) {
    return (
      <li className="stat">
        <span className="stat-label">{label}</span>
        <span className="stat-value">none set</span>
      </li>
    );
  }
  const alarm = r.over || r.left === 0;
  const value = r.over
    ? 'Over the limit'
    : r.ceiling === null
      ? 'No limit set'
      : r.key === 'money' && r.ceiling === 0
        ? 'May not spend'
        : formatAmount(r, r.left ?? 0);
  return (
    <li className={alarm ? 'stat alarm' : lead ? 'stat lead' : 'stat'}>
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      <Stack r={r} />
      <span className="stat-note">
        {r.ceiling !== null ? `of ${formatAmount(r, r.ceiling)} · ` : ''}
        {formatAmount(r, r.confirmed)} used · {formatAmount(r, r.held)} held
        {r.unknown > 0 ? ` (${formatAmount(r, r.unknown)} UNKNOWN)` : ''}
      </span>
    </li>
  );
}

/** Four facts at a glance. An unreadable budget is "not available", never shown as headroom. */
export function TaskGlance({ summary, contract, now }: { summary: JsonObject; contract: JsonObject; now: number }) {
  const budget = readTaskBudget(summary['budget']);
  const rows = budget === null ? [] : budgetRows(budget);
  const unknown = typeof summary['unknown'] === 'number' ? summary['unknown'] : null;
  const reconciliation = typeof summary['reconciliation_status'] === 'string' ? summary['reconciliation_status'] : 'unreadable';
  const validity = validityOf(contract, now);
  return (
    <ul className="stats glance" aria-label="Task at a glance">
      {budget === null ? (
        <li className="stat alarm">
          <span className="stat-label">Budget left</span>
          <span className="stat-value">Not available</span>
          <span className="stat-note">This does not mean budget is left.</span>
        </li>
      ) : (
        <>
          <BudgetTile r={rows.find((r) => r.key === 'money')} label="Money left" lead />
          <BudgetTile r={rows.find((r) => r.key === 'effects')} label="Effects left" lead={false} />
        </>
      )}
      <li className={unknown === null || unknown > 0 ? 'stat alarm' : 'stat'}>
        <span className="stat-label">UNKNOWN outcomes</span>
        <span className="stat-value">{unknown === null ? 'unreadable' : unknown}</span>
        <span className="stat-note">Reconciliation {reconciliation}</span>
      </li>
      <li className={validity.phase === 'open' ? 'stat' : 'stat alarm'}>
        <span className="stat-label">Validity window</span>
        <span className="stat-value">{validity.text}</span>
        <span className="stat-note">
          {validity.expiresAt !== undefined ? (
            <>
              until <SafeText text={validity.expiresAt} />
            </>
          ) : (
            'no readable end'
          )}
        </span>
      </li>
    </ul>
  );
}

const EVENT_FIELDS = ['from_state', 'to_state', 'to_generation', 'actor_type', 'actor_id', 'reason_code', 'occurred_at'];

/** Lifecycle events as a timeline; an event of an unexpected shape is shown verbatim. */
export function LifecycleTimeline({ events }: { events: Json | undefined }) {
  if (!Array.isArray(events)) return <JsonTree value={events} label="Lifecycle events" />;
  if (events.length === 0) return <Empty>No lifecycle events.</Empty>;
  return (
    <ol className="timeline" aria-label="Lifecycle events">
      {events.map((e, i) => {
        const to = isObject(e) ? e['to_state'] : undefined;
        if (!isObject(e) || typeof to !== 'string') {
          return (
            <li key={i}>
              <Inline value={e} />
            </li>
          );
        }
        const text = (k: string) => (typeof e[k] === 'string' || typeof e[k] === 'number' ? String(e[k]) : undefined);
        const from = text('from_state');
        const generation = text('to_generation');
        const actorId = text('actor_id');
        const shown = EVENT_FIELDS.filter((k) => text(k) !== undefined);
        return (
          <li key={i}>
            <span className="when">
              <SafeText text={text('occurred_at') ?? 'time unreadable'} />
            </span>{' '}
            {from !== undefined ? (
              <>
                <Status value={from} /> →{' '}
              </>
            ) : null}
            <Status value={to} />
            {generation !== undefined ? <span className="muted"> · generation {generation}</span> : null} by{' '}
            <SafeText text={text('actor_type') ?? 'unknown actor type'} />
            {actorId !== undefined ? (
              <>
                {' '}
                <SafeText text={actorId} />
              </>
            ) : null}
            {text('reason_code') !== undefined ? (
              <>
                {' '}
                (<SafeText text={text('reason_code') ?? ''} />)
              </>
            ) : null}{' '}
            <Facts o={e} skip={shown} />
          </li>
        );
      })}
    </ol>
  );
}
