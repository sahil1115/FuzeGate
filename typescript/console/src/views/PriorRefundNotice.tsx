import type { Json } from '../api/http';
import { parsePriorRefundNotice, type NoticeItem, type PriorRefundNotice } from '../api/priorRefundNotice';
import { Section, Status } from '../components/Fields';
import { RouteLink } from '../components/RouteLink';
import { SafeText } from '../components/SafeText';

/**
 * LUW-P1 / LUW-P2: the notice of other unresolved refunds for this order or its payment. It is shown
 * apart from the trusted preview and never changes what can be decided. With LUW-P2 it states the
 * bounded containment rule plainly (refunds through FuzeGate, the same registered destination, the
 * same order or payment) and classifies each item AS OBSERVED at the notice timestamp: an item
 * holds an unresolved budget hold exactly when its reservation is HELD or HELD_UNKNOWN. Its wording
 * never promises prevention, safety, completeness or execution. An unavailable or unrecognised
 * check says so plainly; it is never shown as "none", and the absence of a hold never establishes
 * that a refund did not happen.
 */

const TITLE = 'Other unresolved refunds for this order';

const UNAVAILABLE =
  "FuzeGate could not check for other unresolved refunds for this order. This does not mean there are none. Check the order's actions before you decide.";

function amount(item: NoticeItem): string {
  const { minorUnits, currency } = item.amount;
  return `${Math.trunc(minorUnits / 100)}.${String(minorUnits % 100).padStart(2, '0')} ${currency}`;
}

function matched(item: NoticeItem): string {
  return item.matchedOn.length === 2 ? 'order and payment' : item.matchedOn[0] === 'ORDER' ? 'order' : 'payment';
}

/** One listed action reads singular ("1 other refund action ... that has"); more, or a truncated page, plural. */
function isPlural(count: number, truncated: boolean): boolean {
  return count !== 1 || truncated;
}

/** An item holds a budget hold (and so blocks a request that reaches reservation) in this observation. */
function holds(item: NoticeItem): boolean {
  return item.reservationState === 'HELD' || item.reservationState === 'HELD_UNKNOWN';
}

function Row({ item }: { item: NoticeItem }) {
  return (
    <li>
      <RouteLink area="actions" id={item.actionId}>
        <SafeText text={item.actionId} />
      </RouteLink>{' '}
      — state <Status value={item.actionState} />; budget hold{' '}
      {item.reservationState === undefined ? 'none' : <Status value={item.reservationState} />}; recorded effect{' '}
      {item.effectStatus === undefined ? 'none' : <Status value={item.effectStatus} />}; {amount(item)}; created{' '}
      <SafeText text={item.createdAt} />; {item.sameTask ? 'same task' : 'another task'}; matched on {matched(item)}.{' '}
      {holds(item)
        ? `Holds an unresolved budget hold in this observation (${item.reservationState ?? ''}).`
        : 'No unresolved budget hold in this observation.'}
      {item.actionState === 'UNKNOWN' ? (
        <strong className="warn">
          {' '}
          Outcome unknown: the provider may already have made this refund; FuzeGate is still reconciling it.
        </strong>
      ) : null}
    </li>
  );
}

function Body({ notice }: { notice: PriorRefundNotice }) {
  switch (notice.status) {
    case 'NOT_AUTHORIZED':
      return <p>Only refund approvers can see this check.</p>;
    case 'UNAVAILABLE':
    case 'NOT_APPLICABLE':
      return <p className="warn">{UNAVAILABLE}</p>;
    case 'AVAILABLE':
      if (notice.items.length === 0) {
        return (
          <p>
            When checked at <SafeText text={notice.observedAt} />, FuzeGate found no other unresolved refund actions
            for this order or its payment. No unresolved budget hold in this observation. This covers refunds made
            through FuzeGate only; it does not detect the same charge under other identifiers, and the absence of a
            hold does not establish that a refund never happened.
          </p>
        );
      }
      return (
        <>
          <p className="warn">
            When checked at <SafeText text={notice.observedAt} />, FuzeGate found {notice.items.length}
            {notice.truncated ? ' or more' : ''} other refund action{isPlural(notice.items.length, notice.truncated) ? 's' : ''} for this order or its payment
            that {isPlural(notice.items.length, notice.truncated) ? 'have' : 'has'} not reached a final outcome. Any of them may already have
            refunded the customer, or may still do so.
          </p>
          <p>
            This request is a separate refund action. FuzeGate allows one refund at a time for the same registered
            destination and the same order or payment: while another refund still holds its budget hold (HELD or
            HELD_UNKNOWN), a request that reaches reservation is denied and nothing is sent. It would then have to be
            proposed again after the other refund is resolved, under the approval policy that applies then. The rule
            covers refunds made through FuzeGate only; it does not cover refunds made outside FuzeGate or the same
            charge under other identifiers. Review these actions before you decide.
          </p>
          <p className="note">
            Each action below is shown as observed at <SafeText text={notice.observedAt} />; its state may have
            changed since.
          </p>
          <ul>
            {notice.items.map((item) => (
              <Row key={item.actionId} item={item} />
            ))}
          </ul>
          {notice.truncated ? <p className="note">Showing the 10 most recent; there are more.</p> : null}
        </>
      );
  }
}

/**
 * The notice section for one approval read. {@code raw} is the read's {@code prior_refund_notice}
 * member (undefined when the server sent none); {@code refund} says whether the reviewed action is
 * a refund (only refunds get a section).
 */
export function PriorRefundNoticeView({ raw, refund }: { raw: Json | undefined; refund: boolean }) {
  if (raw === undefined) {
    return refund ? (
      <Section title={TITLE} tone="warning">
        <p>This check was not performed.</p>
      </Section>
    ) : null;
  }
  let notice: PriorRefundNotice;
  try {
    notice = parsePriorRefundNotice(raw);
  } catch {
    notice = { status: 'UNAVAILABLE' };
  }
  if (notice.status === 'NOT_APPLICABLE' && !refund) return null;
  return (
    <Section title={TITLE} tone="warning">
      <Body notice={notice} />
    </Section>
  );
}
