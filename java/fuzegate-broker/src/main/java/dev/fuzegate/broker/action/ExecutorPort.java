package dev.fuzegate.broker.action;

import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.domain.execution.ReplyServices;
import dev.fuzegate.domain.release.ResolvedReply;
import dev.fuzegate.domain.resolution.ResolvedRefund;

/**
 * What the broker asks of the credential-owning executor (Phase 10). The broker never reaches the
 * protected system itself: it asks the executor to resolve a refund against the provider and the
 * stored contract, to look up what the provider holds for a committed key, and to dispatch a
 * committed order (which the executor re-checks in full before any effect).
 */
public interface ExecutorPort {

  /** Resolves a refund under a stored contract version. */
  Resolution resolve(RefundServices.ResolutionRequest request);

  /** What the provider holds for a committed downstream key. */
  Lookup lookup(RefundServices.LookupRequest request);

  /**
   * Asks the executor to dispatch a committed order. The answer is informational only: the broker
   * reads the durable outcome, never trusts this reply.
   */
  Dispatch dispatch(DispatchOrder order);

  /** Resolves a customer.reply under a stored contract version, for one run (Phase 12). */
  default ReplyResolution resolveReply(ReplyServices.ResolutionRequest request) {
    return new Unavailable("REPLY_PATH_NOT_CONFIGURED");
  }

  /** What the reply sink holds for a committed downstream key (Phase 12). */
  default ReplyLookup lookupReply(ReplyServices.LookupRequest request) {
    return new Unavailable("REPLY_PATH_NOT_CONFIGURED");
  }

  /** Reply resolution outcome. */
  sealed interface ReplyResolution permits ReplyResolved, Rejected, Unavailable {}

  /**
   * The executor resolved the reply (descriptors only: no raw value, no address).
   *
   * @param reply the trusted resolution
   */
  record ReplyResolved(ResolvedReply reply) implements ReplyResolution {}

  /** Reply lookup outcome. */
  sealed interface ReplyLookup permits ReplyFound, Unavailable {}

  /**
   * The sink's answer for the key.
   *
   * @param answer what it holds
   */
  record ReplyFound(ReplyServices.LookupAnswer answer) implements ReplyLookup {}

  /** Resolution outcome. */
  sealed interface Resolution permits Resolved, Rejected, Unavailable {}

  /**
   * The executor resolved the refund.
   *
   * @param refund the trusted resolution
   */
  record Resolved(ResolvedRefund refund) implements Resolution {}

  /**
   * The executor refused the target (a resolution rejection code).
   *
   * @param reason stable reason
   */
  record Rejected(String reason) implements Resolution, ReplyResolution {}

  /**
   * The executor or the provider could not answer.
   *
   * @param reason stable reason
   */
  record Unavailable(String reason)
      implements Resolution, Lookup, Dispatch, ReplyResolution, ReplyLookup {}

  /** Lookup outcome. */
  sealed interface Lookup permits Found, Unavailable {}

  /**
   * The provider's answer for the key.
   *
   * @param answer what it holds
   */
  record Found(RefundServices.LookupAnswer answer) implements Lookup {}

  /** Dispatch outcome. */
  sealed interface Dispatch permits Answered, Unavailable {}

  /**
   * The executor answered.
   *
   * @param status HTTP-style status
   * @param code stable code (an error code, or OUTCOME_&lt;outcome&gt; for a dispatch)
   */
  record Answered(int status, String code) implements Dispatch {}
}
