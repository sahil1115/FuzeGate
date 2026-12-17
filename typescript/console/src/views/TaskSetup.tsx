import { useState } from 'react';
import { consoleApi } from '../api/console';
import type { JsonObject } from '../api/http';
import { num, obj, objects, optStr, str, strings } from '../api/json';
import { Field, Section, Status } from '../components/Fields';
import { RouteLink } from '../components/RouteLink';
import { SafeText } from '../components/SafeText';
import { Empty, ErrorState, Loading, useLoad } from '../components/States';

/**
 * Sets up a task draft from an approved template. Nothing defaults to "all resources" or to
 * production: the environment has no preselected value, every resource is an exact identifier,
 * and ceilings, validity, workloads and completion conditions are entered explicitly. The draft
 * carries no authority; activation is a separate review by an authorized human.
 */

const DESTINATIONS = ['SUPPORT_SYSTEM', 'PAYMENT_PROVIDER', 'CUSTOMER_CHANNEL'] as const;
const DATA_CLASSES = ['PUBLIC', 'INTERNAL', 'CUSTOMER_PII', 'SUPPORT_CONTENT', 'PAYMENT'] as const;
const KINDS = ['CUSTOMER', 'ORDER', 'TICKET', 'PAYMENT'] as const;
const COMPLETIONS = ['REFUND_RECORDED_FOR_ORDER', 'REPLY_SENT_FOR_TICKET', 'HUMAN_CONFIRMATION'] as const;
const ID = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;

interface Resource {
  kind: (typeof KINDS)[number];
  id: string;
}

function toggle(list: string[], value: string): string[] {
  return list.includes(value) ? list.filter((v) => v !== value) : [...list, value];
}

function integer(value: string): number | null {
  return /^[0-9]{1,9}$/.test(value) ? Number(value) : null;
}

export function TaskSetup() {
  const [loaded, reload] = useLoad(() => consoleApi.templates(), 'templates');
  const [templateKey, setTemplateKey] = useState('');
  const [objective, setObjective] = useState('');
  const [operations, setOperations] = useState<string[]>([]);
  const [environment, setEnvironment] = useState('');
  const [resources, setResources] = useState<Resource[]>([]);
  const [destinations, setDestinations] = useState<string[]>([]);
  const [dataClasses, setDataClasses] = useState<string[]>([]);
  const [ceilings, setCeilings] = useState({ effects: '', records: '', recipients: '', irreversible: '', retries: '', duration: '', spend: '', currency: 'USD' });
  const [validity, setValidity] = useState('');
  const [workload, setWorkload] = useState('');
  const [completion, setCompletion] = useState<{ type: string; kind: string; id: string }>({ type: '', kind: 'ORDER', id: '' });
  const [problems, setProblems] = useState<string[]>([]);
  const [result, setResult] = useState<JsonObject | null>(null);
  const [error, setError] = useState<unknown>(null);

  if (loaded.state === 'loading') return <Loading what="approved templates" />;
  if (loaded.state === 'error') return <ErrorState error={loaded.error} onRetry={reload} />;
  const templates = objects(loaded.data, 'templates');
  if (templates.length === 0) {
    return (
      <div>
        <h1>Set up a task</h1>
        <Empty>No reviewed templates exist for your tenant. Tasks start only from approved templates.</Empty>
      </div>
    );
  }
  const template = templates.find((t) => `${str(t, 'template_id')}@${num(t, 'template_version')}` === templateKey);
  const body = template === undefined ? undefined : obj(template, 'body');

  const build = (): JsonObject | null => {
    const found: string[] = [];
    if (template === undefined || body === undefined) found.push('Choose an approved template.');
    if (objective.trim() === '') found.push('Describe the objective (it is descriptive only).');
    if (operations.length === 0) found.push('Choose at least one operation.');
    if (environment === '') found.push('Choose the environment explicitly.');
    if (resources.length === 0) found.push('List at least one exact resource.');
    for (const r of resources) {
      if (!ID.test(r.id)) found.push(`Resource "${r.id}" is not an exact identifier.`);
    }
    const effects = integer(ceilings.effects);
    const records = integer(ceilings.records);
    const recipients = integer(ceilings.recipients);
    const irreversible = integer(ceilings.irreversible);
    const retries = integer(ceilings.retries);
    const duration = integer(ceilings.duration);
    if ([effects, records, recipients, irreversible, retries, duration].some((v) => v === null)) {
      found.push('Enter every ceiling as a whole number.');
    }
    const spend = ceilings.spend === '' ? null : integer(ceilings.spend);
    if (ceilings.spend !== '' && spend === null) found.push('Spend ceiling must be whole minor units.');
    const seconds = integer(validity);
    if (seconds === null || seconds < 1) found.push('Enter the validity in seconds.');
    if (!ID.test(workload)) found.push('Name the authorized workload.');
    if (completion.type === '') found.push('Choose a completion condition.');
    if (completion.type !== '' && completion.type !== 'HUMAN_CONFIRMATION' && !ID.test(completion.id)) {
      found.push('The completion condition needs an exact resource.');
    }
    setProblems(found);
    if (found.length > 0 || template === undefined) return null;
    const ceilingJson: JsonObject = {
      max_effects: effects ?? 0,
      max_records: records ?? 0,
      max_recipients: recipients ?? 0,
      max_irreversible_effects: irreversible ?? 0,
      max_retries_per_action: retries ?? 0,
      max_duration_seconds: duration ?? 0,
    };
    if (spend !== null) {
      ceilingJson['max_total_spend'] = { minor_units: spend, currency: ceilings.currency };
      ceilingJson['max_single_spend'] = { minor_units: spend, currency: ceilings.currency };
    }
    return {
      schema_version: 'fuzegate.task-draft.v1',
      template_id: str(template, 'template_id'),
      template_version: num(template, 'template_version'),
      objective: objective.trim(),
      operations,
      environment,
      resources: resources.map((r) => ({ kind: r.kind, mode: 'EXACT', resource_id: r.id })),
      unresolved_targets: [],
      destinations: {
        allowed_destination_classes: destinations,
        data_class_rules: dataClasses.map((c) => ({ data_class: c, allowed_destination_classes: destinations })),
      },
      ceilings: ceilingJson,
      validity_seconds: seconds ?? 0,
      workloads: [{ workload_id: workload }],
      completion_conditions: [
        completion.type === 'HUMAN_CONFIRMATION'
          ? { type: completion.type }
          : { type: completion.type, resource: { kind: completion.kind, resource_id: completion.id } },
      ],
    };
  };

  const allowedOps = body === undefined ? [] : strings(body, 'allowed_operations');
  const allowedEnvs = body === undefined ? [] : strings(body, 'environments');
  return (
    <div>
      <h1>Set up a task</h1>
      <p className="note">
        The result is a draft with no authority. An authorized reviewer must activate it
        separately, after seeing its exact permissions.
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const draft = build();
          if (draft === null) return;
          setError(null);
          consoleApi.draft(draft).then(setResult, setError);
        }}
      >
        <Section title="Template">
          <label htmlFor="template">Approved template</label>
          <select id="template" value={templateKey} onChange={(e) => { setTemplateKey(e.target.value); setOperations([]); setEnvironment(''); }}>
            <option value="">Choose…</option>
            {templates.map((t) => {
              const k = `${str(t, 'template_id')}@${num(t, 'template_version')}`;
              return (
                <option key={k} value={k}>
                  {k}
                </option>
              );
            })}
          </select>
        </Section>
        {body !== undefined ? (
          <>
            <Section title="Objective (descriptive only)">
              <label htmlFor="objective">What the task is for</label>
              <textarea id="objective" maxLength={1000} value={objective} onChange={(e) => { setObjective(e.target.value); }} />
            </Section>
            <Section title="Operations">
              <fieldset>
                <legend>Allowed operations (from the template)</legend>
                {allowedOps.map((op) => (
                  <label key={op} className="check">
                    <input type="checkbox" checked={operations.includes(op)} onChange={() => { setOperations(toggle(operations, op)); }} /> {op}
                  </label>
                ))}
              </fieldset>
            </Section>
            <Section title="Environment">
              <fieldset>
                <legend>Environment (no default)</legend>
                {allowedEnvs.map((env) => (
                  <label key={env} className="check">
                    <input type="radio" name="environment" checked={environment === env} onChange={() => { setEnvironment(env); }} /> {env}
                  </label>
                ))}
              </fieldset>
              {environment === 'PRODUCTION' ? (
                <p className="banner stale" role="alert">
                  Production: effects are real. Reviewers will see this prominently.
                </p>
              ) : null}
            </Section>
            <Section title="Exact resources">
              <p className="note">Only exact identifiers. There is no “all resources” option.</p>
              {resources.map((r, i) => (
                <div className="row" key={i}>
                  <label htmlFor={`kind-${i}`}>Kind</label>
                  <select id={`kind-${i}`} value={r.kind} onChange={(e) => { setResources(resources.map((x, j) => (j === i ? { ...x, kind: e.target.value as Resource['kind'] } : x))); }}>
                    {KINDS.map((k) => (
                      <option key={k} value={k}>{k}</option>
                    ))}
                  </select>
                  <label htmlFor={`rid-${i}`}>Identifier</label>
                  <input id={`rid-${i}`} value={r.id} spellCheck={false} onChange={(e) => { setResources(resources.map((x, j) => (j === i ? { ...x, id: e.target.value } : x))); }} />
                  <button type="button" onClick={() => { setResources(resources.filter((_, j) => j !== i)); }}>
                    Remove
                  </button>
                </div>
              ))}
              <button type="button" onClick={() => { setResources([...resources, { kind: 'ORDER', id: '' }]); }}>
                Add resource
              </button>
            </Section>
            <Section title="Destinations and data classes">
              <fieldset>
                <legend>Allowed destination classes</legend>
                {DESTINATIONS.map((d) => (
                  <label key={d} className="check">
                    <input type="checkbox" checked={destinations.includes(d)} onChange={() => { setDestinations(toggle(destinations, d)); }} /> {d}
                  </label>
                ))}
              </fieldset>
              <fieldset>
                <legend>Data classes that may flow to those destinations</legend>
                {DATA_CLASSES.map((c) => (
                  <label key={c} className="check">
                    <input type="checkbox" checked={dataClasses.includes(c)} onChange={() => { setDataClasses(toggle(dataClasses, c)); }} /> {c}
                  </label>
                ))}
              </fieldset>
            </Section>
            <Section title="Ceilings (all explicit)">
              {(
                [
                  ['effects', 'Maximum effects'],
                  ['records', 'Maximum records'],
                  ['recipients', 'Maximum recipients'],
                  ['irreversible', 'Maximum irreversible effects'],
                  ['retries', 'Maximum retries per action'],
                  ['duration', 'Maximum duration (seconds)'],
                  ['spend', 'Maximum spend (minor units; blank for none)'],
                ] as const
              ).map(([k, label]) => (
                <div className="row" key={k}>
                  <label htmlFor={`ceiling-${k}`}>{label}</label>
                  <input id={`ceiling-${k}`} inputMode="numeric" value={ceilings[k]} onChange={(e) => { setCeilings({ ...ceilings, [k]: e.target.value }); }} />
                </div>
              ))}
              <div className="row">
                <label htmlFor="ceiling-currency">Currency</label>
                <input id="ceiling-currency" value={ceilings.currency} maxLength={3} onChange={(e) => { setCeilings({ ...ceilings, currency: e.target.value.toUpperCase() }); }} />
              </div>
            </Section>
            <Section title="Validity, workload and completion">
              <div className="row">
                <label htmlFor="validity">Valid for (seconds)</label>
                <input id="validity" inputMode="numeric" value={validity} onChange={(e) => { setValidity(e.target.value); }} />
              </div>
              <div className="row">
                <label htmlFor="workload">Authorized workload</label>
                <input id="workload" spellCheck={false} value={workload} onChange={(e) => { setWorkload(e.target.value); }} />
              </div>
              <div className="row">
                <label htmlFor="completion-type">Completion condition</label>
                <select id="completion-type" value={completion.type} onChange={(e) => { setCompletion({ ...completion, type: e.target.value }); }}>
                  <option value="">Choose…</option>
                  {COMPLETIONS.map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
                {completion.type !== '' && completion.type !== 'HUMAN_CONFIRMATION' ? (
                  <>
                    <label htmlFor="completion-kind">Resource kind</label>
                    <select id="completion-kind" value={completion.kind} onChange={(e) => { setCompletion({ ...completion, kind: e.target.value }); }}>
                      {KINDS.map((k) => (
                        <option key={k} value={k}>{k}</option>
                      ))}
                    </select>
                    <label htmlFor="completion-id">Resource</label>
                    <input id="completion-id" spellCheck={false} value={completion.id} onChange={(e) => { setCompletion({ ...completion, id: e.target.value }); }} />
                  </>
                ) : null}
              </div>
            </Section>
          </>
        ) : null}
        {problems.length > 0 ? (
          <div className="state error" role="alert">
            <p>The draft is incomplete:</p>
            <ul>
              {problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          </div>
        ) : null}
        <button type="submit">Submit draft (no authority)</button>
      </form>
      {error !== null ? <ErrorState error={error} /> : null}
      {result !== null ? (
        <div className="banner ok" role="status">
          <dl>
            <Field label="Draft">
              <SafeText text={str(result, 'draft_id')} />
            </Field>
            <Field label="Status">
              <Status value={str(result, 'status')} />
            </Field>
            <Field label="Needs clarification">
              <SafeText text={strings(result, 'clarifications').join(', ') || 'nothing'} />
            </Field>
          </dl>
          {optStr(result, 'task_id') !== undefined ? (
            <p>
              Draft task created; it permits nothing until activated.{' '}
              <RouteLink area="tasks" id={optStr(result, 'task_id') ?? ''} suffix="review">
                Review activation
              </RouteLink>
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
