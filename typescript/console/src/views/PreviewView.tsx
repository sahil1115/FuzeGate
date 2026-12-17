import type { JsonObject } from '../api/http';
import { isObject, money, num, obj, objects, optStr, str, strings } from '../api/json';
import { Digest, Field, JsonTree, Section, Status } from '../components/Fields';
import { SafeText } from '../components/SafeText';

/**
 * The trusted preview exactly as the server built it. Refund and reply previews get a structured
 * layout; every other member is still shown below, so nothing the server sent is hidden. The only
 * agent-authored content inside a preview (reply free-text slots) is labelled as such.
 */

const SHOWN = new Set([
  'schema_version',
  'operation',
  'target',
  'recipient',
  'amount',
  'refund_reason',
  'state_before',
  'state_after',
  'template_id',
  'slots',
  'label_classes',
  'label_subjects',
  'reply_binding',
  'max_effect',
  'reversibility',
  'durable_side_effects',
  'destination',
  'policy',
  'risk',
  'approval',
  'confirmation',
  'task',
]);

function Effect({ preview }: { preview: JsonObject }) {
  const reversibility = str(preview, 'reversibility');
  return (
    <Section title="Effect ceiling and reversibility" tone="trusted">
      <dl>
        <Field label="Maximum effect">
          <JsonTree value={obj(preview, 'max_effect')} label="Maximum effect" />
        </Field>
        <Field label="Reversibility">
          <Status value={reversibility} />
          {reversibility.includes('IRREVERSIBLE') ? (
            <strong className="warn"> This effect cannot be undone.</strong>
          ) : null}
        </Field>
        <Field label="Durable side effects">
          <JsonTree value={preview['durable_side_effects']} />
        </Field>
        <Field label="Destination">
          <JsonTree value={obj(preview, 'destination')} label="Destination" />
        </Field>
      </dl>
    </Section>
  );
}

function Policy({ preview }: { preview: JsonObject }) {
  const policy = obj(preview, 'policy');
  const risk = obj(preview, 'risk');
  return (
    <Section title="Policy and risk" tone="trusted">
      <dl>
        <Field label="Policy bundle">
          <Digest value={str(policy, 'bundle_digest')} />
        </Field>
        <Field label="Policy revision">{num(policy, 'revision')}</Field>
        <Field label="Decision">
          <Status value={str(policy, 'outcome')} /> — <SafeText text={str(policy, 'reason')} />
        </Field>
        <Field label="Determining policies">
          <JsonTree value={policy['determining_policies']} />
        </Field>
        <Field label="Obligations">
          <JsonTree value={policy['obligations']} />
        </Field>
        <Field label="Risk">
          <Status value={str(risk, 'level')} /> (revision {num(risk, 'revision')})
        </Field>
      </dl>
    </Section>
  );
}

function TaskContext({ preview }: { preview: JsonObject }) {
  const task = obj(preview, 'task');
  return (
    <Section title="Task context (bound into the approval)" tone="trusted">
      <dl>
        <Field label="Task">
          <SafeText text={str(task, 'task_id')} />
        </Field>
        <Field label="Contract version">{num(task, 'contract_version')}</Field>
        <Field label="Contract digest">
          <Digest value={str(task, 'contract_digest')} />
        </Field>
        <Field label="Lifecycle generation">{num(task, 'lifecycle_generation')}</Field>
        <Field label="Environment">
          <Status value={str(task, 'environment')} />
        </Field>
      </dl>
    </Section>
  );
}

function Refund({ preview }: { preview: JsonObject }) {
  const target = obj(preview, 'target');
  const recipient = obj(preview, 'recipient');
  return (
    <Section title="Exact action: refund" tone="trusted">
      <p className="headline">
        Refund <strong>{money(obj(preview, 'amount'))}</strong> on order{' '}
        <strong>
          <SafeText text={str(target, 'order_id')} />
        </strong>
      </p>
      <dl>
        <Field label="Customer">
          <SafeText text={str(target, 'customer_id')} />
        </Field>
        <Field label="Payment">
          <SafeText text={str(target, 'payment_id')} />
        </Field>
        <Field label="Recipient">
          <SafeText text={str(recipient, 'kind')} /> ·{' '}
          <SafeText text={str(recipient, 'reference')} />
        </Field>
        <Field label="Reason">
          <SafeText text={str(preview, 'refund_reason')} />
        </Field>
        <Field label="Refundable before">
          {money(obj(obj(preview, 'state_before'), 'refundable_remaining'))}
        </Field>
        <Field label="Refundable after">
          {money(obj(obj(preview, 'state_after'), 'refundable_remaining'))}
        </Field>
      </dl>
    </Section>
  );
}

function Slot({ slot }: { slot: JsonObject }) {
  const type = str(slot, 'type');
  const agent = slot['agent_authored'] === true;
  return (
    <li className={agent ? 'slot agent' : 'slot'}>
      <p>
        <strong>
          <SafeText text={str(slot, 'slot')} />
        </strong>{' '}
        <span className="muted">({type})</span>{' '}
        {agent ? <span className="badge untrusted">Agent-authored text — not verified</span> : null}
      </p>
      {type === 'FREE_TEXT' ? <SafeText text={str(slot, 'text')} block /> : null}
      {type === 'ORDER_ID' ? <SafeText text={str(slot, 'order_id')} /> : null}
      {type === 'REFERENCE' ? (
        <dl>
          <Field label="Reference">
            <SafeText text={str(slot, 'reference_id')} />
          </Field>
          <Field label="Field">
            <SafeText text={str(slot, 'field')} />
          </Field>
          <Field label="Data class">
            <Status value={str(slot, 'data_class')} />
          </Field>
          <Field label="Data subject">
            <SafeText text={str(slot, 'subject')} />
          </Field>
          <Field label="Source">
            <JsonTree value={slot['source']} label="Source" />
          </Field>
          <Field label="Value binding">
            <Digest value={str(slot, 'value_binding')} />
          </Field>
          <Field label="Declassification">
            {optStr(slot, 'declassification_id') !== undefined ? (
              <SafeText text={optStr(slot, 'declassification_id') ?? ''} />
            ) : (
              <span className="muted">none</span>
            )}
          </Field>
        </dl>
      ) : null}
    </li>
  );
}

function Reply({ preview }: { preview: JsonObject }) {
  const target = obj(preview, 'target');
  const recipient = obj(preview, 'recipient');
  return (
    <Section title="Exact action: customer reply" tone="trusted">
      <p className="headline">
        Reply to ticket{' '}
        <strong>
          <SafeText text={str(target, 'ticket_id')} />
        </strong>{' '}
        using template{' '}
        <strong>
          <SafeText text={str(preview, 'template_id')} />
        </strong>
      </p>
      <dl>
        <Field label="Recipient">
          <SafeText text={str(recipient, 'customer_id')} /> via{' '}
          <SafeText text={str(recipient, 'channel')} /> ({num(recipient, 'count')} recipient,
          from the ticket; not chosen by the agent)
        </Field>
        <Field label="Run label (data classes)">
          {strings(preview, 'label_classes').map((c) => (
            <Status key={c} value={c} />
          ))}
        </Field>
        <Field label="Run label (data subjects)">
          <SafeText text={strings(preview, 'label_subjects').join(', ') || 'none'} />
        </Field>
        <Field label="Reply binding">
          <Digest value={str(preview, 'reply_binding')} />
        </Field>
      </dl>
      <h3>Template slots</h3>
      <ul className="slots">
        {objects(preview, 'slots').map((slot, i) => (
          <Slot key={i} slot={slot} />
        ))}
      </ul>
      <p className="note">
        References are shown as bound descriptors; the executor resolves values only after every
        release check.
      </p>
    </Section>
  );
}

/**
 * The trusted preview. `part` lets the approval workspace show the exact action beside the
 * decision and the technical bindings further down; together the parts render everything.
 */
export function PreviewView({
  preview,
  digest,
  part = 'all',
}: {
  preview: JsonObject;
  digest: string;
  part?: 'all' | 'action' | 'bindings';
}) {
  const operation = str(preview, 'operation');
  const rest: JsonObject = {};
  for (const [k, v] of Object.entries(preview)) {
    if (!SHOWN.has(k)) rest[k] = v;
  }
  const action =
    part === 'bindings' ? null : (
      <>
        {operation === 'refund.create' ? <Refund preview={preview} /> : null}
        {operation === 'customer.reply' ? <Reply preview={preview} /> : null}
        {operation !== 'refund.create' && operation !== 'customer.reply' ? (
          <Section title={`Exact action: ${operation}`} tone="trusted">
            <JsonTree value={preview} label="Preview" />
          </Section>
        ) : null}
      </>
    );
  if (part === 'action') return <div className="preview">{action}</div>;
  return (
    <div className="preview">
      {action}
      <TaskContext preview={preview} />
      <Effect preview={preview} />
      <Policy preview={preview} />
      <Section title="Identity, versions and binding" tone="trusted">
        <JsonTree value={rest} label="Other trusted fields" />
        <dl>
          <Field label="Preview digest (what your decision binds)">
            <Digest value={digest} />
          </Field>
        </dl>
      </Section>
    </div>
  );
}

export function approvalRequirement(preview: JsonObject): {
  tier: string;
  typed: string[];
  confirmation: JsonObject;
  mfa: boolean;
  required: number;
} {
  const approval = obj(preview, 'approval');
  const confirmation = preview['confirmation'];
  return {
    tier: str(approval, 'tier'),
    typed: strings(approval, 'typed_confirmation'),
    confirmation: isObject(confirmation) ? confirmation : {},
    mfa: approval['mfa_required'] === true,
    required: num(approval, 'approvals_required'),
  };
}
