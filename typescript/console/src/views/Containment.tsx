import { useEffect, useState } from 'react';
import {
  bodyDigest,
  prepareKill,
  prepareKillState,
  prepareRecovery,
  prepareReport,
  PrepareError,
  sendPrepared,
  type PreparedRequest,
} from '../api/admin';
import type { JsonObject } from '../api/http';
import { isObject } from '../api/json';
import { Field, JsonTree, Section, Status } from '../components/Fields';
import { SafeText } from '../components/SafeText';
import { ErrorState } from '../components/States';

/**
 * Kill and recovery through the supervisor's independent admin route. This view does not use the
 * console session or the control service at all, so it keeps working if they are down, and the
 * emergency CLI keeps working if this console is down. The operator's token is bound to the exact
 * request shown here, used once and then discarded; it is never stored.
 */

const REPORT_ALARMS = ['NOT_QUIESCENT', 'PARTIAL', 'UNVERIFIED', 'QUIESCENT_WITH_RESIDUAL_EFFECTS'];

function Honest({ answer }: { answer: JsonObject }) {
  const notes: string[] = [];
  const text = JSON.stringify(answer);
  if (answer['authorized_from'] === 'LAST_KNOWN_REGISTRY') {
    notes.push('Authorized from the last-known operator registry: the database was unreachable.');
  }
  if (typeof answer['database'] === 'string' && answer['database'] !== 'WRITTEN') {
    notes.push(`Database step: ${answer['database']}. The kill is latched in the supervisor; durable recording may be incomplete.`);
  }
  const quiescence = answer['quiescence'];
  if (isObject(quiescence) && typeof quiescence['verdict'] === 'string') {
    const verdict = quiescence['verdict'];
    if (REPORT_ALARMS.includes(verdict)) {
      notes.push(`Containment verdict ${verdict}: containment is not confirmed complete.`);
    }
  }
  if (isObject(quiescence)) {
    const work = quiescence['work'];
    if (isObject(work)) {
      const count = (k: string) => (typeof work[k] === 'number' ? work[k] : 0);
      if (count('unknown') > 0) {
        notes.push(`${count('unknown')} effect(s) UNKNOWN: they stay held and reported, never resent.`);
      }
      if (count('in_flight_outcome_pending') > 0) {
        notes.push(`${count('in_flight_outcome_pending')} in-flight effect(s) with outcome pending.`);
      }
      if (count('uncancellable') > 0 || count('in_flight_completed_uncancellable') > 0) {
        notes.push('Some effects completed or could not be cancelled; they are not undone.');
      }
      if (count('dispatched_after_cut') > 0) {
        notes.push(`${count('dispatched_after_cut')} dispatch(es) after the cut: investigate.`);
      }
    }
    const residual = quiescence['unresolved_effects'];
    if (Array.isArray(residual) && residual.length > 0) {
      notes.push(`${residual.length} unresolved effect(s) remain for reconciliation.`);
    }
  }
  if (text.includes('"UNKNOWN"')) notes.push('The report names UNKNOWN outcomes.');
  if (notes.length === 0) return null;
  return (
    <div className="banner stale" role="alert">
      <strong>Partial or uncertain containment:</strong>
      <ul>
        {notes.map((n) => (
          <li key={n}>{n}</li>
        ))}
      </ul>
    </div>
  );
}

function Prepared({ request, onSent }: { request: PreparedRequest; onSent: (a: JsonObject) => void }) {
  const [digest, setDigest] = useState<string | null>(null);
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    let live = true;
    void bodyDigest(request.body).then((d) => {
      if (live) setDigest(d);
    });
    return () => {
      live = false;
    };
  }, [request.body]);
  return (
    <Section title="Exact request" tone="warning">
      <dl>
        <Field label="Method and path">
          <code>
            {request.method} {request.path}
          </code>
        </Field>
        <Field label="Body (exact bytes)">
          <pre className="untrusted-text">{request.body === '' ? '(empty)' : request.body}</pre>
        </Field>
        <Field label="Body SHA-256">
          <code>{digest ?? '…'}</code>
        </Field>
        {request.scope !== undefined ? (
          <Field label="Confirmed scope">
            <strong>{request.scope}</strong>
          </Field>
        ) : null}
      </dl>
      <p className="note">
        Mint a single-use operator token for exactly this method, path and body with the emergency
        CLI (<code>DevTool mint-operator</code> in development), then paste it here. The console
        never signs anything.
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (token === '' || busy) return;
          setBusy(true);
          setError(null);
          const used = token;
          setToken('');
          sendPrepared(request, used).then(
            (answer) => {
              setBusy(false);
              onSent(answer);
            },
            (err: unknown) => {
              setBusy(false);
              setError(err);
            },
          );
        }}
      >
        <label htmlFor="operator-token">Operator token (used once, not stored)</label>
        <input
          id="operator-token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={token}
          onChange={(e) => {
            setToken(e.target.value);
          }}
        />
        <button type="submit" className="deny" disabled={token === '' || busy}>
          Send to the supervisor
        </button>
      </form>
      {error !== null ? (
        error instanceof PrepareError ? (
          <p className="state error" role="alert">
            {error.message}
          </p>
        ) : (
          <ErrorState error={error} />
        )
      ) : null}
    </Section>
  );
}

export function Containment({ tenant }: { tenant: string | null }) {
  const [mode, setMode] = useState<'kill' | 'report' | 'state' | 'recover'>('kill');
  const [form, setForm] = useState({ tenant: tenant ?? '', run: '', reason: 'SUSPECTED_COMPROMISE', rotate: false, confirm: '', killId: '', generation: '' });
  const [prepared, setPrepared] = useState<PreparedRequest | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [answer, setAnswer] = useState<JsonObject | null>(null);
  const expectedScope =
    mode === 'kill'
      ? form.run.trim() === ''
        ? `TENANT:${form.tenant.trim()}`
        : `RUN:${form.run.trim()}`
      : `TENANT:${form.tenant.trim()}`;

  const prepare = () => {
    setProblem(null);
    setAnswer(null);
    try {
      setPrepared(
        mode === 'kill'
          ? prepareKill({ tenant: form.tenant, run: form.run, reasonCode: form.reason, rotateCredentials: form.rotate, confirmScope: form.confirm })
          : mode === 'recover'
            ? prepareRecovery({ tenant: form.tenant, expectedGeneration: form.generation, reasonCode: form.reason, confirmScope: form.confirm })
            : mode === 'report'
              ? prepareReport(form.killId)
              : prepareKillState(form.tenant),
      );
    } catch (e) {
      setPrepared(null);
      setProblem(e instanceof PrepareError ? e.message : 'The request could not be prepared.');
    }
  };

  return (
    <div>
      <h1>Containment</h1>
      <p className="banner scope">
        Emergency kill and recovery use the supervisor&apos;s independent admin route, never the
        ordinary console backend. If this console is unavailable, use the emergency CLI.
      </p>
      <div className="actions" role="tablist" aria-label="Containment operation">
        {(
          [
            ['kill', 'Kill'],
            ['report', 'Kill report'],
            ['state', 'Kill state'],
            ['recover', 'Recovery'],
          ] as const
        ).map(([m, label]) => (
          <button
            key={m}
            type="button"
            role="tab"
            aria-selected={mode === m}
            onClick={() => {
              setMode(m);
              setPrepared(null);
              setAnswer(null);
              setProblem(null);
              setForm({ ...form, confirm: '', reason: m === 'recover' ? 'INCIDENT_RESOLVED' : 'SUSPECTED_COMPROMISE' });
            }}
          >
            {label}
          </button>
        ))}
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          prepare();
        }}
      >
        {mode !== 'report' ? (
          <div className="row">
            <label htmlFor="c-tenant">Tenant</label>
            <input id="c-tenant" spellCheck={false} value={form.tenant} onChange={(e) => { setForm({ ...form, tenant: e.target.value }); }} />
          </div>
        ) : (
          <div className="row">
            <label htmlFor="c-kill">Kill id</label>
            <input id="c-kill" spellCheck={false} value={form.killId} onChange={(e) => { setForm({ ...form, killId: e.target.value }); }} />
          </div>
        )}
        {mode === 'kill' ? (
          <>
            <div className="row">
              <label htmlFor="c-run">Run (blank kills the whole tenant)</label>
              <input id="c-run" spellCheck={false} value={form.run} onChange={(e) => { setForm({ ...form, run: e.target.value }); }} />
            </div>
            <label className="check">
              <input type="checkbox" checked={form.rotate} onChange={() => { setForm({ ...form, rotate: !form.rotate }); }} /> Also rotate provider credentials
            </label>
          </>
        ) : null}
        {mode === 'recover' ? (
          <div className="row">
            <label htmlFor="c-gen">Expected kill generation</label>
            <input id="c-gen" inputMode="numeric" value={form.generation} onChange={(e) => { setForm({ ...form, generation: e.target.value }); }} />
          </div>
        ) : null}
        {mode === 'kill' || mode === 'recover' ? (
          <>
            <div className="row">
              <label htmlFor="c-reason">Reason code</label>
              <input id="c-reason" spellCheck={false} value={form.reason} onChange={(e) => { setForm({ ...form, reason: e.target.value }); }} />
            </div>
            <div className="row">
              <label htmlFor="c-confirm">
                Type the scope to confirm: <strong>{expectedScope}</strong>
              </label>
              <input id="c-confirm" autoComplete="off" spellCheck={false} value={form.confirm} onChange={(e) => { setForm({ ...form, confirm: e.target.value }); }} />
            </div>
          </>
        ) : null}
        <button type="submit" disabled={(mode === 'kill' || mode === 'recover') && form.confirm !== expectedScope}>
          Prepare exact request
        </button>
      </form>
      {problem !== null ? (
        <p className="state error" role="alert">
          {problem}
        </p>
      ) : null}
      {prepared !== null ? <Prepared key={`${prepared.method}${prepared.path}${prepared.body}`} request={prepared} onSent={setAnswer} /> : null}
      {answer !== null ? (
        <Section title="Supervisor answer">
          <Honest answer={answer} />
          {typeof answer['outcome'] === 'string' ? (
            <p>
              Outcome: <Status value={answer['outcome']} />
            </p>
          ) : null}
          <JsonTree value={answer} label="Supervisor answer" />
          <p className="note">
            <SafeText text="The console shows the supervisor's report as sent; it never marks containment complete on its own." />
          </p>
        </Section>
      ) : null}
    </div>
  );
}
