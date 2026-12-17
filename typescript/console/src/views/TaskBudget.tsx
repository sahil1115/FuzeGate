import type { Json } from '../api/http';
import {
  budgetRows,
  formatAmount,
  formatMinor,
  readTaskBudget,
  refundOutlook,
  type BudgetRow,
  type PendingRefund,
  type TaskBudget,
} from '../api/taskBudget';
import { Section } from '../components/Fields';
import { SafeText } from '../components/SafeText';

/**
 * How much of the task's cumulative ceilings its recorded effects use: confirmed, held (in flight
 * or UNKNOWN) and what is left. Advisory: FuzeGate checks the budget again when it reserves, and a
 * company budget may be lower than the task ceiling. An unavailable observation is never shown as
 * headroom. Its banners are labelled notes, not live regions: they are static advisory text shown on
 * load, and must never compete with a decision's own status or a page's alerts.
 */

const UNAVAILABLE =
  "FuzeGate could not show this task's budget use. This does not mean budget is left: FuzeGate still checks every action's budget when it reserves.";

/** A glance at used plus held against the limit; the table text carries the figures. */
function Bar({ r }: { r: BudgetRow }) {
  if (r.ceiling === null || r.ceiling === 0) return null;
  return (
    <meter
      aria-hidden="true"
      min={0}
      max={r.ceiling}
      value={Math.min(r.ceiling, r.confirmed + r.held)}
      low={r.ceiling * 0.5}
      high={r.ceiling * 0.8}
      optimum={0}
    />
  );
}

function Rows({ rows }: { rows: BudgetRow[] }) {
  return (
    <table className="list budget">
      <caption className="visually-hidden">Budget used under this task</caption>
      <thead>
        <tr>
          <th scope="col">Ceiling</th>
          <th scope="col">Task limit</th>
          <th scope="col">Used</th>
          <th scope="col">Held (in flight or UNKNOWN)</th>
          <th scope="col">Left</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.key} className={r.over || r.left === 0 ? 'exhausted' : undefined}>
            <th scope="row">
              {r.label}
              <Bar r={r} />
            </th>
            <td>
              {r.ceiling === null ? 'none set' : r.key === 'money' && r.ceiling === 0 ? 'may not spend' : formatAmount(r, r.ceiling)}
            </td>
            <td>{formatAmount(r, r.confirmed)}</td>
            <td>
              {formatAmount(r, r.held)}
              {r.unknown > 0 ? <strong className="warn"> ({formatAmount(r, r.unknown)} UNKNOWN)</strong> : null}
            </td>
            <td>{r.left === null ? '—' : r.over ? <strong className="warn">over the limit</strong> : formatAmount(r, r.left)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Notes({ budget, rows }: { budget: TaskBudget; rows: BudgetRow[] }) {
  const unknown = rows.filter((r) => r.unknown > 0);
  const over = rows.filter((r) => r.over);
  return (
    <>
      {unknown.length > 0 ? (
        <p className="banner stale" role="note" aria-label="UNKNOWN effects hold budget">
          <strong>Part of the held budget belongs to effects whose outcome is UNKNOWN.</strong> They
          may already have happened. Their budget stays held until reconciliation establishes the
          outcome; it never becomes free on its own.
        </p>
      ) : null}
      {over.length > 0 ? (
        <p className="banner stale" role="note" aria-label="Over the limit">
          <strong>Use is above the current limit for {over.map((r) => r.label.toLowerCase()).join(', ')}.</strong>{' '}
          A later contract version lowered the ceiling below what was already used. New effects that
          need this budget will be refused.
        </p>
      ) : null}
      <p className="note">
        Advisory: observed at <SafeText text={budget.observedAt} /> against the ceilings of contract
        version {budget.contractVersion}, cumulative across every version, run and retry. FuzeGate
        checks the budget again when it reserves each action, and a company budget may be lower
        than the task limit. Money counts each effect&apos;s reserved amount.
      </p>
    </>
  );
}

/** The task page: the full table. */
export function TaskBudgetSection({ raw }: { raw: Json | undefined }) {
  const budget = readTaskBudget(raw);
  return (
    <Section title="Budget used under this task">
      {budget === null ? (
        <p className="note" role="note">
          {UNAVAILABLE}
        </p>
      ) : (
        <>
          <Rows rows={budgetRows(budget)} />
          <Notes budget={budget} rows={budgetRows(budget)} />
        </>
      )}
    </Section>
  );
}

function Outlook({ budget, amount }: { budget: TaskBudget; amount: PendingRefund }) {
  const o = refundOutlook(budget, amount);
  const refund = formatMinor(amount.minor, amount.currency);
  if (o.kind === 'fits') {
    return (
      <p className="banner ok" role="note" aria-label="Budget outlook">
        If approved and sent, this {refund} refund would leave {formatMinor(o.leftAfter, o.currency)} of the
        task&apos;s {formatMinor(o.ceiling, o.currency)} limit.
      </p>
    );
  }
  if (o.kind === 'currency') {
    return (
      <p className="banner stale" role="note" aria-label="Budget outlook">
        <strong>This refund is in {o.currency}, but the task&apos;s spending limit is in {o.ceilingCurrency}.</strong>{' '}
        FuzeGate will refuse it when it reserves budget.
      </p>
    );
  }
  return (
    <p className="banner stale" role="note" aria-label="Budget outlook">
      <strong>
        {o.reason === 'MONEY'
          ? `This ${refund} refund is more than the ${formatMinor(o.left, o.currency)} left under the task's limit.`
          : o.reason === 'EFFECTS'
            ? 'The task has no effects left under its limit.'
            : 'The task has no irreversible effects left under its limit.'}
      </strong>{' '}
      If you approve it now, FuzeGate will refuse it when it reserves budget
      {o.held > 0
        ? `, unless effects now held (${o.reason === 'MONEY' ? formatMinor(o.held, o.currency) : String(o.held)}${
            o.unknown > 0 ? ', some with an UNKNOWN outcome' : ''
          }) are first reconciled to no effect`
        : ''}
      . Approving does not raise the limit; only a reviewed task change can.
    </p>
  );
}

/**
 * The approval page: the same table, and for an open refund request (which has not reserved any
 * budget yet) what approving it would leave.
 */
export function ApprovalBudget({
  raw,
  refund,
}: {
  raw: Json | undefined;
  refund: PendingRefund | null;
}) {
  const budget = readTaskBudget(raw);
  return (
    <Section title="Task budget (advisory)">
      {budget === null ? (
        <p className="note" role="note">
          {UNAVAILABLE}
        </p>
      ) : (
        <>
          {refund !== null ? <Outlook budget={budget} amount={refund} /> : null}
          <Rows rows={budgetRows(budget)} />
          <Notes budget={budget} rows={budgetRows(budget)} />
        </>
      )}
    </Section>
  );
}
