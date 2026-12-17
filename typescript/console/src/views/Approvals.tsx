import { useId, useState } from 'react';
import { consoleApi } from '../api/console';
import type { Json, JsonObject } from '../api/http';
import { bool, money, num, obj, objects, optNum, optObj, optStr, str } from '../api/json';
import {
  describeRemaining,
  nextWaiting,
  remainingMs,
  safeSummary,
  SOON_MS,
  urgency,
  useApprovalQueue,
  useNow,
  votedBy,
  voteCount,
  waitingFor,
} from '../approvals/queue';
import { Digest, Field, Section, Status } from '../components/Fields';
import { RouteLink } from '../components/RouteLink';
import { SafeText } from '../components/SafeText';
import { describe, Empty, ErrorState, Loading, useLoad } from '../components/States';
import { approvalRequirement, PreviewView } from './PreviewView';
import { PriorRefundNoticeView } from './PriorRefundNotice';
import { ApprovalBudget } from './TaskBudget';
import { formatMinor, readTaskBudget, refundOutlook, type PendingRefund } from '../api/taskBudget';

const TYPED_LABELS: Record<string, string> = {
  TARGET: 'Target',
  AMOUNT: 'Amount',
  RECIPIENT: 'Recipient',
};

function clock(at: number): string {
  return new Date(at).toLocaleTimeString();
}

function TimeLeft({ approval, now }: { approval: JsonObject; now: number }) {
  const remaining = remainingMs(approval, now);
  const level = urgency(remaining);
  const text = describeRemaining(remaining);
  return (
    <span className={level === 'ok' ? undefined : 'warn'}>
      {level === 'soon' ? `Expiring soon: ${text}` : text}
    </span>
  );
}

/** Vote progress as dots (decorative; the text beside it carries the count). */
function VoteDots({ votes, required }: { votes: number; required: number | undefined }) {
  if (required === undefined || required < 1 || required > 5) return null;
  return (
    <span className="vote-dots" aria-hidden="true">
      {Array.from({ length: required }, (_, i) => (
        <span key={i} className={i < votes ? 'dot on' : 'dot'} />
      ))}
    </span>
  );
}

function InboxRow({
  approval,
  principal,
  now,
  fresh,
}: {
  approval: JsonObject;
  principal: string | null;
  now: number;
  fresh: boolean;
}) {
  const id = str(approval, 'approval_id');
  const preview = optObj(approval, 'trusted_preview') ?? {};
  const summary = safeSummary(preview);
  const tier = optObj(preview, 'approval');
  const task = optObj(preview, 'task');
  const mine = votedBy(approval, principal);
  const waiting = waitingFor(approval, principal, now);
  const level = urgency(remainingMs(approval, now));
  const required = optNum(approval, 'approvals_required');
  return (
    <tr className={[waiting ? '' : 'done', waiting && level === 'soon' ? 'soon' : ''].join(' ').trim() || undefined}>
      <td>
        <RouteLink area="approvals" id={id}>
          <SafeText text={id} />
        </RouteLink>
        {fresh ? <span className="badge new"> New</span> : null}
      </td>
      <td>
        {summary !== undefined ? (
          <span className="row-ask">
            <SafeText text={summary} />
          </span>
        ) : (
          <span className="muted">Summary unavailable; open the request to review it.</span>
        )}
        {task !== undefined && optStr(task, 'task_id') !== undefined ? (
          <span className="muted row-task">
            {' '}
            · task <SafeText text={optStr(task, 'task_id') ?? ''} />
          </span>
        ) : null}
      </td>
      <td>
        <span className="tier">
          <SafeText text={(tier !== undefined ? optStr(tier, 'tier') : undefined) ?? 'unknown'} />
        </span>
        {tier?.['mfa_required'] === true ? <span className="muted"> · MFA</span> : null}
      </td>
      <td className="votes">
        <VoteDots votes={voteCount(approval)} required={required} />
        {voteCount(approval)} of {required ?? '?'}
        {mine ? <strong> · you voted</strong> : null}
      </td>
      <td>
        <span className={`time-pill ${level}`}>
          <TimeLeft approval={approval} now={now} />
        </span>
      </td>
      <td className="open">
        <RouteLink area="approvals" id={id}>
          Review{' '}
          <span className="visually-hidden">{id}</span>
        </RouteLink>
      </td>
    </tr>
  );
}

/** Refund amounts waiting for this approver, per currency, from the trusted previews. */
function refundTotals(waiting: JsonObject[]): { totals: [string, number][]; unreadable: number } {
  const sums = new Map<string, number>();
  let unreadable = 0;
  for (const a of waiting) {
    const preview = optObj(a, 'trusted_preview') ?? {};
    if (preview['operation'] !== 'refund.create') continue;
    const amount = optObj(preview, 'amount');
    const minor = amount?.['minor_units'];
    const currency = amount?.['currency'];
    if (typeof minor !== 'number' || !Number.isSafeInteger(minor) || minor < 0 || typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency)) {
      unreadable += 1;
      continue;
    }
    sums.set(currency, (sums.get(currency) ?? 0) + minor);
  }
  return { totals: [...sums.entries()].sort(([x], [y]) => x.localeCompare(y)), unreadable };
}

/** The queue at a glance. Counts come from the list on screen; the server decides every request. */
function QueueStats({ waiting, all, now }: { waiting: JsonObject[]; all: number; now: number }) {
  const soon = waiting.filter((a) => urgency(remainingMs(a, now)) === 'soon').length;
  const { totals, unreadable } = refundTotals(waiting);
  const money =
    totals.length === 0 ? (unreadable > 0 ? 'unreadable' : 'none') : totals.map(([c, m]) => formatMinor(m, c)).join(' + ');
  return (
    <ul className="stats" aria-label="Queue at a glance">
      <li className="stat lead">
        <span className="stat-label">Waiting for you</span>
        <span className="stat-value">{waiting.length}</span>
      </li>
      <li className={soon > 0 ? 'stat alarm' : 'stat'}>
        <span className="stat-label">Expiring within {SOON_MS / 60_000} min</span>
        <span className="stat-value">{soon}</span>
      </li>
      <li className="stat">
        <span className="stat-label">Refunds waiting for you</span>
        <span className="stat-value">{money}</span>
        {unreadable > 0 && totals.length > 0 ? (
          <span className="stat-note">and {unreadable} amount(s) that could not be read</span>
        ) : null}
      </li>
      <li className="stat">
        <span className="stat-label">Pending in your tenant</span>
        <span className="stat-value">{all}</span>
      </li>
    </ul>
  );
}

/** The oldest request waiting for this approver, as the page's one primary action. */
function UpNext({ next, waiting, now }: { next: JsonObject; waiting: JsonObject[]; now: number }) {
  const preview = optObj(next, 'trusted_preview') ?? {};
  // Oldest first stays the order; a request about to lapse is flagged so it is not missed.
  const nextLeft = remainingMs(next, now);
  const sooner = waiting
    .filter((a) => a !== next && urgency(remainingMs(a, now)) === 'soon')
    .filter((a) => nextLeft === undefined || (remainingMs(a, now) ?? Infinity) < nextLeft)
    .sort((x, y) => (remainingMs(x, now) ?? 0) - (remainingMs(y, now) ?? 0))[0];
  const soonerSummary = sooner === undefined ? undefined : safeSummary(optObj(sooner, 'trusted_preview') ?? {});
  const tier = optObj(preview, 'approval');
  const task = optObj(preview, 'task');
  const irreversible = (optStr(preview, 'reversibility') ?? '').includes('IRREVERSIBLE');
  return (
    <section className="up-next" aria-label="Up next">
      <p className="eyebrow">Up next · oldest first</p>
      <Ask preview={preview} />
      <ul className="chips" aria-label="Next request facts">
        <li className={urgency(remainingMs(next, now)) === 'ok' ? 'chip' : 'chip alarm'}>
          <TimeLeft approval={next} now={now} />
        </li>
        {irreversible ? <li className="chip alarm">Cannot be undone</li> : null}
        {tier !== undefined && optStr(tier, 'tier') !== undefined ? (
          <li className="chip">
            Tier <SafeText text={optStr(tier, 'tier') ?? ''} />
            {tier['mfa_required'] === true ? ' · MFA required' : ''}
          </li>
        ) : null}
        <li className="chip">
          {voteCount(next)} of {optNum(next, 'approvals_required') ?? '?'} approvals
        </li>
        {task !== undefined && optStr(task, 'task_id') !== undefined ? (
          <li className="chip">
            Task <SafeText text={optStr(task, 'task_id') ?? ''} />
          </li>
        ) : null}
      </ul>
      <p className="cta-row">
        <RouteLink area="approvals" id={str(next, 'approval_id')}>
          Review the next request waiting for you
        </RouteLink>
      </p>
      {sooner !== undefined ? (
        <p className="sooner">
          <strong>Expiring sooner:</strong>{' '}
          <RouteLink area="approvals" id={str(sooner, 'approval_id')}>
            <SafeText text={soonerSummary ?? str(sooner, 'approval_id')} />
          </RouteLink>{' '}
          (<TimeLeft approval={sooner} now={now} />)
        </p>
      ) : null}
    </section>
  );
}

/**
 * The approver's queue: what each request is, how long it has left, who still needs to vote, and
 * the next request to open. It refreshes itself while the approver is using the console. Each
 * approval is still decided one exact action at a time on its own page.
 */
export function ApprovalInbox({ principal = null }: { principal?: string | null }) {
  const [queue, refresh] = useApprovalQueue();
  const now = useNow();
  const [mineOnly, setMineOnly] = useState(true);
  const { approvals, error, updatedAt, paused, baseline } = queue;
  if (approvals === null) {
    if (error !== null) return <ErrorState error={error} onRetry={refresh} />;
    return <Loading what="approval requests" />;
  }
  const waiting = approvals.filter((a) => waitingFor(a, principal, now));
  const shown = mineOnly ? waiting : approvals;
  const next = nextWaiting(approvals, principal, now);
  return (
    <div className="inbox">
      <div className="page-head">
        <div>
          <h1>Approval inbox</h1>
          <p className="lede">
            Pending exact-action approvals in your tenant, oldest first. Hard denials never appear
            here and cannot be overridden. Each approval is decided on its own page; there is no bulk
            approval.
          </p>
        </div>
        <div className="queue-bar">
          <label className="check switch">
            <input
              type="checkbox"
              checked={mineOnly}
              onChange={(e) => {
                setMineOnly(e.target.checked);
              }}
            />{' '}
            Only requests waiting for my vote
          </label>
          <button type="button" onClick={refresh}>
            Refresh
          </button>
        </div>
      </div>
      <p role="status" aria-live="polite" className="visually-hidden">
        <strong>{waiting.length}</strong> waiting for your vote · {approvals.length} pending in your
        tenant
      </p>
      <QueueStats waiting={waiting} all={approvals.length} now={now} />
      {error !== null ? (
        <p className="warn" role="alert">
          Could not refresh: {describe(error).message} Showing the list from{' '}
          {updatedAt !== null ? clock(updatedAt) : 'earlier'}.
        </p>
      ) : null}
      {next !== undefined ? <UpNext next={next} waiting={waiting} now={now} /> : null}
      <div className="queue-head">
        <h2>{mineOnly ? 'Waiting for your vote' : 'All pending requests'}</h2>
        <p className="note">
          {updatedAt !== null ? `Updated ${clock(updatedAt)}. ` : null}
          {paused
            ? 'Auto-refresh is paused while this console is not being used, so your session can still time out. It resumes when you use the console.'
            : 'Refreshes automatically while you use the console.'}{' '}
          Time left uses this computer&apos;s clock; the server checks expiry itself.
        </p>
      </div>
      {shown.length === 0 ? (
        <Empty>
          {approvals.length === 0
            ? 'No approvals are waiting.'
            : 'Nothing is waiting for your vote. Clear the filter to see every pending request.'}
        </Empty>
      ) : (
        <div className="table-scroll" role="region" aria-label="Pending approvals" tabIndex={0}>
          <table className="list queue">
            <caption className="visually-hidden">Pending approvals</caption>
            <thead>
              <tr>
                <th scope="col">Request</th>
                <th scope="col">Exact action</th>
                <th scope="col">Tier</th>
                <th scope="col">Votes</th>
                <th scope="col">Time left</th>
                <th scope="col">
                  <span className="visually-hidden">Open</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {shown.map((a) => {
                const id = str(a, 'approval_id');
                return (
                  <InboxRow
                    key={id}
                    approval={a}
                    principal={principal}
                    now={now}
                    fresh={baseline !== null && !baseline.has(id)}
                  />
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/**
 * After a decision, or on a request that can no longer be decided: the next request waiting for
 * this approver, so working the queue never means going back to the inbox by hand.
 */
function NextRequest({ current, principal }: { current: string; principal: string | null }) {
  const [loaded] = useLoad(() => consoleApi.approvals(), `next-after:${current}`);
  const now = useNow();
  if (loaded.state === 'loading') return <p className="note">Looking for the next request…</p>;
  if (loaded.state === 'error') {
    return (
      <p className="note">
        <a href="#/approvals">Back to the approval inbox</a>
      </p>
    );
  }
  let next: JsonObject | undefined;
  try {
    next = nextWaiting(objects(loaded.data, 'approvals'), principal, now, current);
  } catch {
    next = undefined;
  }
  if (next === undefined) {
    return (
      <p className="next">
        No other request is waiting for your vote. <a href="#/approvals">Back to the approval inbox</a>
      </p>
    );
  }
  const summary = safeSummary(optObj(next, 'trusted_preview') ?? {});
  return (
    <p className="next">
      <RouteLink area="approvals" id={str(next, 'approval_id')}>
        Review the next request waiting for you
      </RouteLink>
      {summary !== undefined ? (
        <>
          : <SafeText text={summary} />
        </>
      ) : null}{' '}
      (<TimeLeft approval={next} now={now} />)
    </p>
  );
}

function Freshness({ freshness }: { freshness: JsonObject }) {
  if (!bool(freshness, 'reapproval_required')) return null;
  const replaced = optStr(freshness, 'replaced_by');
  return (
    <div className="banner stale" role="alert">
      <strong>This preview is no longer current.</strong> Reason:{' '}
      <SafeText text={optStr(freshness, 'stale_reason') ?? 'UNKNOWN'} />. A new approval of a new
      preview is required; this one cannot be approved.
      {replaced !== undefined ? (
        <>
          {' '}
          <RouteLink area="approvals" id={replaced}>
            Open the current request
          </RouteLink>
        </>
      ) : null}
    </div>
  );
}

function DecisionForm({
  approvalId,
  previewDigest,
  preview,
  hints,
  onDecided,
}: {
  approvalId: string;
  previewDigest: string;
  preview: JsonObject;
  hints: JsonObject;
  onDecided: (message: string) => void;
}) {
  const requirement = approvalRequirement(preview);
  const [typed, setTyped] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const formId = useId();
  const complete = requirement.typed.every((f) => (typed[f] ?? '') !== '');

  const decide = async (decision: 'APPROVE' | 'DENY') => {
    setBusy(true);
    setError(null);
    try {
      // Only the verdict, the digest the server sent and the typed values leave the browser.
      const result = await consoleApi.decide(
        approvalId,
        decision,
        previewDigest,
        decision === 'APPROVE' ? typed : {},
      );
      onDecided(
        `Recorded ${decision}. Request status: ${str(result, 'status')} (${num(result, 'approvals')} of ${num(result, 'approvals_required')} approvals).`,
      );
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title="Your decision">
      <p className="note">
        Tier <strong>{requirement.tier}</strong>; {requirement.required} distinct approval(s)
        required{requirement.mfa ? '; multi-factor authentication required' : ''}. The server
        checks your role, MFA, quorum, expiry and freshness again; these hints are advisory.
      </p>
      <ul className="hints">
        {!bool(hints, 'holds_approver_role') ? (
          <li className="warn">You do not hold the approver role for this operation.</li>
        ) : null}
        {requirement.mfa && !bool(hints, 'mfa_present') ? (
          <li className="warn">Your sign-in carries no MFA; an approval will be refused.</li>
        ) : null}
        {bool(hints, 'already_voted') ? <li>You have already voted on this request.</li> : null}
        {str(hints, 'mfa_assurance') === 'DEVELOPMENT_SIMULATED' ? (
          <li className="warn">MFA here is simulated by a development identity provider.</li>
        ) : null}
      </ul>
      <form
        id={formId}
        onSubmit={(e) => {
          e.preventDefault();
          if (complete && !busy) void decide('APPROVE');
        }}
      >
        {requirement.typed.map((field) => {
          const expected = requirement.confirmation[field];
          return (
            <div className="typed" key={field}>
              <label htmlFor={`${formId}-${field}`}>
                Type the {TYPED_LABELS[field] ?? field} exactly:{' '}
                <code>
                  <SafeText text={typeof expected === 'string' ? expected : '(unavailable)'} />
                </code>
              </label>
              <input
                id={`${formId}-${field}`}
                autoComplete="off"
                spellCheck={false}
                value={typed[field] ?? ''}
                onChange={(e) => {
                  setTyped({ ...typed, [field]: e.target.value });
                }}
              />
            </div>
          );
        })}
        <div className="actions">
          <button type="submit" className="approve" disabled={!complete || busy}>
            Approve this exact action
          </button>
          <button
            type="button"
            className="deny"
            disabled={busy}
            onClick={() => {
              void decide('DENY');
            }}
          >
            Deny
          </button>
        </div>
      </form>
      {error !== null ? <ErrorState error={error} /> : null}
    </Section>
  );
}

/** A refund preview's budget use, or null for any other operation or a malformed amount. */
function pendingRefund(preview: JsonObject): PendingRefund | null {
  if (preview['operation'] !== 'refund.create') return null;
  const amount = optObj(preview, 'amount');
  const minor = amount?.['minor_units'];
  const currency = amount?.['currency'];
  if (typeof minor !== 'number' || !Number.isSafeInteger(minor) || minor < 0) return null;
  if (typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency)) return null;
  // As the planner counts it: unknown durability is durable, anything not REVERSIBLE is not.
  const durable = preview['durable_side_effects'] !== false;
  return { minor, currency, durable, irreversible: durable && preview['reversibility'] !== 'REVERSIBLE' };
}

/**
 * The request in one line, built from the trusted preview: what would happen and to what. It is
 * a reading aid only; the exact-action section below remains the full record the decision binds.
 */
function askParts(preview: JsonObject): { lead: string; subject: string; detail?: string } | null {
  try {
    const operation = str(preview, 'operation');
    if (operation === 'refund.create') {
      const target = obj(preview, 'target');
      return {
        lead: 'Refund',
        subject: money(obj(preview, 'amount')),
        detail: `Order ${str(target, 'order_id')} · customer ${str(target, 'customer_id')}`,
      };
    }
    if (operation === 'customer.reply') {
      return {
        lead: 'Reply to ticket',
        subject: str(obj(preview, 'target'), 'ticket_id'),
        detail: `Template ${str(preview, 'template_id')}`,
      };
    }
    return { lead: '', subject: operation };
  } catch {
    return null;
  }
}

function Ask({ preview }: { preview: JsonObject }) {
  const parts = askParts(preview);
  if (parts === null) {
    return <p className="ask-target">Summary unavailable; review the exact action below.</p>;
  }
  return (
    <>
      <p className="ask">
        {parts.lead !== '' ? `${parts.lead} ` : null}
        <strong>
          <SafeText text={parts.subject} />
        </strong>
      </p>
      {parts.detail !== undefined ? (
        <p className="ask-target">
          <SafeText text={parts.detail} />
        </p>
      ) : null}
    </>
  );
}

type BudgetChip = 'fits' | 'exceeds' | 'currency' | null;

/**
 * The advisory budget outlook for an open refund, as one word for the summary; null when there is
 * nothing to say or the budget could not be read (never shown as "fits"). The Task budget section
 * carries the figures and the reasons.
 */
function budgetChip(raw: Json | undefined, refund: PendingRefund | null): BudgetChip {
  if (refund === null) return null;
  const budget = readTaskBudget(raw);
  if (budget === null) return null;
  return refundOutlook(budget, refund).kind;
}

/** Status, risk and progress as chips, so the request can be judged before reading the detail. */
function RequestFacts({
  approval,
  preview,
  actionId,
  budget,
  now,
}: {
  approval: JsonObject;
  preview: JsonObject;
  actionId: string;
  budget: BudgetChip;
  now: number;
}) {
  const status = str(approval, 'status');
  let requirement: ReturnType<typeof approvalRequirement> | null;
  try {
    requirement = approvalRequirement(preview);
  } catch {
    requirement = null;
  }
  const irreversible = (optStr(preview, 'reversibility') ?? '').includes('IRREVERSIBLE');
  return (
    <ul className="chips" aria-label="Request facts">
      <li className="chip">
        <Status value={status} />
      </li>
      {status === 'PENDING' ? (
        <li className="chip">
          <TimeLeft approval={approval} now={now} />
        </li>
      ) : null}
      {irreversible ? <li className="chip alarm">Cannot be undone</li> : null}
      {budget === 'exceeds' ? <li className="chip alarm">Over the task budget</li> : null}
      {budget === 'currency' ? <li className="chip alarm">Not in the task budget currency</li> : null}
      {budget === 'fits' ? <li className="chip">Within the task budget</li> : null}
      {requirement !== null ? (
        <li className="chip">
          Tier <SafeText text={requirement.tier} />
          {requirement.mfa ? ' · MFA required' : ''}
        </li>
      ) : null}
      <li className="chip">
        {voteCount(approval)} of {optNum(approval, 'approvals_required') ?? '?'} approvals
      </li>
      <li className="chip">
        Action{' '}
        <RouteLink area="actions" id={actionId}>
          <SafeText text={actionId} />
        </RouteLink>
      </li>
    </ul>
  );
}

/**
 * The approver's decision workspace. The request summary comes first; the checks an approver
 * needs (the exact action, other unresolved refunds, task budget, agent rationale) sit beside the
 * decision, which stays in view on wide screens; the technical bindings follow. On narrow screens
 * the order is summary, checks, decision, bindings. Every section the server sent is still shown.
 */
export function ApprovalDetail({ id, principal = null }: { id: string; principal?: string | null }) {
  const [loaded, reload] = useLoad(() => consoleApi.approval(id), `approval:${id}`);
  const [outcome, setOutcome] = useState<string | null>(null);
  const now = useNow();
  if (loaded.state === 'loading') return <Loading what="the approval request" />;
  if (loaded.state === 'error') return <ErrorState error={loaded.error} onRetry={reload} />;
  const doc = loaded.data;
  let approval: JsonObject;
  let preview: JsonObject;
  let digest: string;
  try {
    approval = obj(doc, 'approval');
    preview = obj(approval, 'trusted_preview');
    digest = str(approval, 'trusted_preview_digest');
  } catch (e) {
    return <ErrorState error={e} />;
  }
  const freshness = obj(doc, 'freshness');
  const status = str(approval, 'status');
  const rationale = optObj(approval, 'unverified_agent_rationale');
  const task = obj(doc, 'task');
  const actionId = str(doc, 'action_id');
  const open = status === 'PENDING' && !bool(freshness, 'reapproval_required');
  const refund = open ? pendingRefund(preview) : null;
  return (
    <div className="workspace-page">
      <div className="decision-summary">
        <h1 tabIndex={-1}>
          Approval <SafeText text={id} />
        </h1>
        <Ask preview={preview} />
        <RequestFacts
          approval={approval}
          preview={preview}
          actionId={actionId}
          budget={budgetChip(task['budget'], refund)}
          now={now}
        />
      </div>
      <Freshness freshness={freshness} />
      {outcome !== null ? (
        <div className="banner ok" role="status">
          <p>{outcome}</p>
          <NextRequest current={id} principal={principal} />
        </div>
      ) : null}
      <div className="workspace">
        <div className="ws-checks">
          <PreviewView preview={preview} digest={digest} part="action" />
          <PriorRefundNoticeView
            raw={doc['prior_refund_notice']}
            refund={str(preview, 'operation') === 'refund.create'}
          />
          <ApprovalBudget raw={task['budget']} refund={refund} />
          <Section title="Unverified agent rationale" tone="untrusted">
            <p className="note">
              Written by the agent. FuzeGate did not verify it and it grants nothing. Links and markup
              in it are shown as plain text.
            </p>
            {rationale !== undefined ? (
              <SafeText text={str(rationale, 'text')} block />
            ) : (
              <Empty>The agent gave no rationale.</Empty>
            )}
          </Section>
        </div>
        <div className="ws-rail">
          {open ? (
            <DecisionForm
              approvalId={id}
              previewDigest={digest}
              preview={preview}
              hints={obj(doc, 'caller_hints')}
              onDecided={(message) => {
                setOutcome(message);
                reload();
              }}
            />
          ) : (
            <Section title="Decision">
              <p>
                No decision can be recorded on this request (status <Status value={status} />
                {optStr(approval, 'status_reason') !== undefined ? (
                  <>
                    , <SafeText text={optStr(approval, 'status_reason') ?? ''} />
                  </>
                ) : null}
                ). There is no override.
              </p>
              {outcome === null ? <NextRequest current={id} principal={principal} /> : null}
            </Section>
          )}
          <p className="note binds">
            Your decision binds preview digest <Digest value={digest} />
          </p>
        </div>
        <div className="ws-details">
          <h2 className="group-title">Technical bindings</h2>
          <p className="note">
            What the server bound into this request. The server checks your decision against all
            of it again.
          </p>
          <Section title="Request record">
            <dl>
              <Field label="Status">
                <Status value={status} />
              </Field>
              <Field label="Expires">
                <SafeText text={str(approval, 'expires_at')} />
              </Field>
              <Field label="Votes">
                {objects(approval, 'votes').length} of {num(approval, 'approvals_required')} required
              </Field>
            </dl>
          </Section>
          <Section title="Current task state">
            <dl>
              <Field label="Lifecycle">
                <Status value={optStr(task, 'lifecycle_state') ?? 'UNAVAILABLE'} />
              </Field>
              <Field label="Current contract version">
                {task['contract_version'] === undefined ? 'unavailable' : num(task, 'contract_version')}
              </Field>
              <Field label="Preview still bound to the current task">
                {bool(freshness, 'task_current') ? 'yes' : <Status value="NOT_CURRENT" />}
              </Field>
            </dl>
          </Section>
          <PreviewView preview={preview} digest={digest} part="bindings" />
        </div>
      </div>
    </div>
  );
}

export function decisionError(error: unknown): string {
  return describe(error).message;
}
