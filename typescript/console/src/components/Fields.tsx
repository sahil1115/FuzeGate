import type { Json, JsonObject } from '../api/http';
import { SafeText } from './SafeText';

/** A labelled value row; values are always rendered as text. */
export function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="field">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

const ALARM = /UNKNOWN|PARTIAL|NOT_QUIESCENT|UNVERIFIED|FAILED|UNAVAILABLE|IRREVERSIBLE|BLOCKED/;

/** A status word; words that mean "not known to be safe" are marked, never softened. */
export function Status({ value }: { value: string }) {
  const alarm = ALARM.test(value);
  return (
    <span className={alarm ? 'status alarm' : 'status'}>
      {alarm ? '⚠ ' : ''}
      <SafeText text={value} />
    </span>
  );
}

/** Renders any server JSON as a nested definition list of inert text (for fields not modelled). */
export function JsonTree({ value, label }: { value: Json | undefined; label?: string }) {
  if (value === undefined) return null;
  if (value === null || typeof value !== 'object') {
    const text = value === null ? 'null' : String(value);
    return typeof value === 'string' ? <Status value={text} /> : <SafeText text={text} />;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return <span className="muted">none</span>;
    return (
      <ol className="json-list" aria-label={label}>
        {value.map((item, i) => (
          <li key={i}>
            <JsonTree value={item} />
          </li>
        ))}
      </ol>
    );
  }
  const entries = Object.entries(value);
  return (
    <dl className="json-object" aria-label={label}>
      {entries.map(([k, v]) => (
        <Field key={k} label={k}>
          <JsonTree value={v} />
        </Field>
      ))}
    </dl>
  );
}

export function Digest({ value }: { value: string }) {
  return (
    <code className="digest" title="Digest">
      <SafeText text={value} />
    </code>
  );
}

export function Section({
  title,
  children,
  tone,
}: {
  title: string;
  children: React.ReactNode;
  tone?: 'trusted' | 'untrusted' | 'warning';
}) {
  return (
    <section className={tone ? `panel ${tone}` : 'panel'} aria-label={title}>
      <h2>{title}</h2>
      {children}
    </section>
  );
}

export function keys(o: JsonObject): string[] {
  return Object.keys(o);
}
