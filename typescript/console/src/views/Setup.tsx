import { useEffect, useRef, useState } from 'react';
import { Field, Section, Status } from '../components/Fields';
import { SafeText } from '../components/SafeText';
import {
  assess,
  DRAFT_NOTICE,
  exportDraft,
  MODES,
  stepsFor,
  type FieldDef,
  type FieldState,
  type Mode,
  type Owner,
  type StepDef,
  type Values,
} from '../setup/draft';

/**
 * ENV-LOCAL setup-draft workflow (ADR-0025 local draft-UI boundary). Development builds only. It
 * keeps an untrusted draft in memory and can export it as a labelled JSON file. It makes no
 * network request, never contacts an address typed into it, and never verifies, approves,
 * activates or applies anything. Preview personas are synthetic fixtures, not authentication.
 */

const MODE_LABEL: Record<Mode, string> = {
  ENTERPRISE_CUSTOMER_OPERATED: 'Enterprise, customer-operated',
  MANAGED_INDIVIDUAL: 'Individual, managed by FuzeGate',
};

interface Persona {
  readonly id: string;
  readonly label: string;
  readonly edits: readonly Owner[];
}

/** Synthetic preview fixtures. Choosing one changes what the form lets you edit; it proves nothing. */
const PERSONAS: Record<Mode, readonly Persona[]> = {
  ENTERPRISE_CUSTOMER_OPERATED: [
    { id: 'admin', label: 'Customer administrator (synthetic preview: demo-admin)', edits: ['customer'] },
  ],
  MANAGED_INDIVIDUAL: [
    { id: 'customer', label: 'Individual customer (synthetic preview: demo-owner)', edits: ['customer'] },
    { id: 'operator', label: 'FuzeGate operator (synthetic preview: demo-operator)', edits: ['fuzegate'] },
  ],
};

const STATUS_WORD: Record<FieldState['status'], string> = {
  missing: 'MISSING',
  'optional-empty': 'NOT PROVIDED (optional)',
  invalid: 'INVALID',
  supplied: 'INFORMATION SUPPLIED',
};

function emptyDrafts(): Record<Mode, Record<string, string>> {
  return { ENTERPRISE_CUSTOMER_OPERATED: {}, MANAGED_INDIVIDUAL: {} };
}

function download(text: string, name: string): void {
  // A local file download of the draft; nothing is sent anywhere.
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.rel = 'noopener';
  a.click();
  URL.revokeObjectURL(url);
}

function Input({
  def,
  value,
  state,
  editable,
  owner,
  onChange,
}: {
  def: FieldDef;
  value: string;
  state: FieldState;
  editable: boolean;
  owner: Owner;
  onChange: (v: string) => void;
}) {
  const id = `setup-${def.id}`;
  const helpId = `${id}-help`;
  const errorId = `${id}-error`;
  const invalid = state.status === 'invalid';
  const describedBy = invalid ? `${helpId} ${errorId}` : helpId;
  if (!editable) {
    return (
      <Field label={`${def.label} (${def.row})`}>
        {value.trim() === '' ? (
          <span className="status alarm">
            {owner === 'fuzegate' ? '⚠ Awaiting FuzeGate setup' : '⚠ Awaiting the customer'}
          </span>
        ) : (
          <>
            <SafeText text={value} /> <Status value={STATUS_WORD[state.status]} />
          </>
        )}
      </Field>
    );
  }
  return (
    <div className="setup-field">
      <label htmlFor={id}>
        {def.label} <span className="muted">({def.row}{def.required ? '' : ', optional'})</span>
      </label>
      {def.kind === 'choice' ? (
        <select
          id={id}
          value={value}
          aria-describedby={describedBy}
          aria-invalid={invalid}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        >
          <option value="">Choose…</option>
          {(def.choices ?? []).map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      ) : (
        <input
          id={id}
          type="text"
          inputMode={def.kind === 'minutes' || def.kind === 'days' ? 'numeric' : undefined}
          autoComplete="off"
          spellCheck={false}
          value={value}
          aria-describedby={describedBy}
          aria-invalid={invalid}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        />
      )}
      <p id={helpId} className="note">
        {def.help}
      </p>
      {invalid ? (
        <p id={errorId} className="warn" role="note">
          {state.reason}
        </p>
      ) : null}
    </div>
  );
}

function Review({
  mode,
  values,
  onExport,
  exported,
  onReset,
}: {
  mode: Mode;
  values: Values;
  onExport: () => void;
  exported: string | null;
  onReset: () => void;
}) {
  const a = assess(mode, values);
  const [confirmReset, setConfirmReset] = useState(false);
  return (
    <>
      <Section title="Draft status" tone="warning">
        <dl>
          <Field label="Requested mode">
            <SafeText text={MODE_LABEL[mode]} /> <span className="muted">(a request, not an admission fact)</span>
          </Field>
          <Field label="Information supplied">
            {a.supplied} of {a.required} required items
          </Field>
          <Field label="Verified">
            <Status value="UNVERIFIED" /> This preview cannot verify any identity, provider or custodian.
          </Field>
          <Field label="Approved">
            <Status value="NOT APPROVED" /> Nothing here is an approval or activation.
          </Field>
        </dl>
      </Section>
      <Section title="Missing or invalid items" tone="untrusted">
        {a.missing.length === 0 && a.invalid.length === 0 ? (
          <p>No required item is missing or malformed. That still means supplied, not verified.</p>
        ) : (
          <ul aria-label="Missing or invalid items">
            {a.missing.map((d) => (
              <li key={d.id}>
                {d.row} · {d.label}: <Status value="MISSING" />
              </li>
            ))}
            {a.invalid.map(({ def, reason }) => (
              <li key={def.id}>
                {def.row} · {def.label}: <Status value="INVALID" /> {reason}
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title="Summary of supplied information">
        {stepsFor(mode).map((step) => (
          <dl key={step.id} aria-label={`Summary: ${step.title}`}>
            {step.fields.map((def) => {
              const state = a.fields[def.id] ?? { status: 'missing' as const };
              const raw = values[def.id] ?? '';
              return (
                <Field key={def.id} label={`${step.title} · ${def.label} (${def.row})`}>
                  {raw.trim() === '' ? null : <SafeText text={raw} />}{' '}
                  <Status value={STATUS_WORD[state.status]} />
                </Field>
              );
            })}
          </dl>
        ))}
      </Section>
      <Section title="Export or reset" tone="warning">
        <p className="note" role="note">
          {DRAFT_NOTICE}
        </p>
        <div className="actions">
          <button type="button" onClick={onExport}>
            Export untrusted draft (JSON)
          </button>
          {confirmReset ? (
            <>
              <button
                type="button"
                className="deny"
                onClick={() => {
                  setConfirmReset(false);
                  onReset();
                }}
              >
                Confirm: discard this draft
              </button>
              <button
                type="button"
                onClick={() => {
                  setConfirmReset(false);
                }}
              >
                Keep the draft
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={() => {
                setConfirmReset(true);
              }}
            >
              Reset draft
            </button>
          )}
        </div>
        {exported === null ? null : (
          <>
            <p className="badge untrusted">Exported draft — untrusted input</p>
            <SafeText text={exported} block />
          </>
        )}
      </Section>
    </>
  );
}

export function Setup() {
  const [mode, setMode] = useState<Mode>('ENTERPRISE_CUSTOMER_OPERATED');
  const [drafts, setDrafts] = useState<Record<Mode, Record<string, string>>>(emptyDrafts);
  const [stepIndex, setStepIndex] = useState<Record<Mode, number>>({
    ENTERPRISE_CUSTOMER_OPERATED: 0,
    MANAGED_INDIVIDUAL: 0,
  });
  const [personaId, setPersonaId] = useState<Record<Mode, string>>({
    ENTERPRISE_CUSTOMER_OPERATED: 'admin',
    MANAGED_INDIVIDUAL: 'customer',
  });
  const [exported, setExported] = useState<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const moved = useRef(false);

  const steps: readonly StepDef[] = stepsFor(mode);
  const index = Math.min(stepIndex[mode], steps.length - 1);
  const step = steps[index] ?? steps[0];
  const values = drafts[mode];
  const persona = PERSONAS[mode].find((p) => p.id === personaId[mode]) ?? PERSONAS[mode][0];
  const a = assess(mode, values);

  useEffect(() => {
    // Move focus to the new step heading for keyboard and screen-reader users (not on first render).
    if (moved.current) heading.current?.focus();
    moved.current = true;
  }, [index, mode]);

  if (step === undefined || persona === undefined) return null;

  const go = (i: number) => {
    setStepIndex({ ...stepIndex, [mode]: i });
  };
  const set = (id: string, v: string) => {
    setDrafts({ ...drafts, [mode]: { ...values, [id]: v } });
    setExported(null);
  };
  const stepCounts = (s: StepDef) => {
    const required = s.fields.filter((f) => f.required);
    const done = required.filter((f) => a.fields[f.id]?.status === 'supplied').length;
    return `${done}/${required.length}`;
  };
  const isReview = step.id === 'review';
  const editable = (owner: Owner) => isReview || persona.edits.includes(owner);

  return (
    <article className="setup">
      <h1 tabIndex={-1}>Setup draft</h1>
      <p className="banner scope" role="note">
        Local development preview. This builds an untrusted draft in memory only: nothing is sent,
        verified, approved, activated or applied, and leaving or reloading the page discards it.
      </p>
      <Section title="Requested mode and preview view">
        <fieldset>
          <legend>Requested mode (a request only; never an admission fact)</legend>
          {MODES.map((m) => (
            <label key={m} className="check">
              <input
                type="radio"
                name="setup-mode"
                checked={mode === m}
                onChange={() => {
                  setMode(m);
                  setExported(null);
                }}
              />{' '}
              {MODE_LABEL[m]}
            </label>
          ))}
        </fieldset>
        <fieldset>
          <legend>Preview as (synthetic fixture; not sign-in or authorization)</legend>
          {PERSONAS[mode].map((p) => (
            <label key={p.id} className="check">
              <input
                type="radio"
                name="setup-persona"
                checked={persona.id === p.id}
                onChange={() => {
                  setPersonaId({ ...personaId, [mode]: p.id });
                }}
              />{' '}
              {p.label}
            </label>
          ))}
        </fieldset>
        {mode === 'MANAGED_INDIVIDUAL' ? (
          <p className="note">
            Individual customers supply only their own account information. FuzeGate supplies and
            operates the infrastructure, identity and custody shown as “Awaiting FuzeGate setup”.
          </p>
        ) : (
          <p className="note">
            Enterprise customers supply their deployment settings through their own trusted
            administrators.
          </p>
        )}
      </Section>
      <nav aria-label="Setup steps">
        <ol className="steps">
          {steps.map((s, i) => (
            <li key={s.id}>
              <button
                type="button"
                aria-current={i === index ? 'step' : undefined}
                onClick={() => {
                  go(i);
                }}
              >
                {i + 1}. {s.title}
                {s.id === 'review' ? '' : ` (${stepCounts(s)})`}
                {mode === 'MANAGED_INDIVIDUAL' && s.id !== 'review'
                  ? s.owner === 'fuzegate'
                    ? ' — FuzeGate'
                    : ' — you'
                  : ''}
              </button>
            </li>
          ))}
        </ol>
      </nav>
      <section className="panel" aria-labelledby="setup-step-heading">
        <h2 id="setup-step-heading" ref={heading} tabIndex={-1}>
          {step.title}
        </h2>
        <p className="note">{step.intro}</p>
        {mode === 'MANAGED_INDIVIDUAL' && !isReview ? (
          <p className="muted">
            {step.owner === 'fuzegate'
              ? 'FuzeGate-managed infrastructure requirement.'
              : 'Customer-owned information.'}
          </p>
        ) : null}
        {step.fields.map((def) => (
          <Input
            key={`${mode}-${def.id}`}
            def={def}
            value={values[def.id] ?? ''}
            state={a.fields[def.id] ?? { status: 'missing' }}
            editable={editable(step.owner)}
            owner={step.owner}
            onChange={(v) => {
              set(def.id, v);
            }}
          />
        ))}
        {isReview ? (
          <Review
            mode={mode}
            values={values}
            exported={exported}
            onExport={() => {
              const text = exportDraft(mode, values, new Date());
              setExported(text);
              download(text, `fuzegate-setup-draft-UNTRUSTED-${mode}-v1.json`);
            }}
            onReset={() => {
              setDrafts({ ...drafts, [mode]: {} });
              setStepIndex({ ...stepIndex, [mode]: 0 });
              setExported(null);
            }}
          />
        ) : null}
        <div className="actions">
          <button
            type="button"
            disabled={index === 0}
            onClick={() => {
              go(index - 1);
            }}
          >
            Back
          </button>
          <button
            type="button"
            disabled={index === steps.length - 1}
            onClick={() => {
              go(index + 1);
            }}
          >
            Next
          </button>
        </div>
      </section>
    </article>
  );
}
