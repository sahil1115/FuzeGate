package dev.fuzegate.executor.dispatch;

import dev.fuzegate.adapters.payments.RefundAdapter;
import dev.fuzegate.adapters.payments.RefundTargetResolver;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.ReceiptId;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.Resolution;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.executor.credential.Credentials;
import dev.fuzegate.executor.kill.KillLiveness;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The credential-owning executor's refund dispatch (Phase 8). One order is dispatched only when, in
 * this order:
 *
 * <ol>
 *   <li>the platform dispatch guard permits sensitive dispatch (it does not until Phases 10 and 11
 *       pass; component tests construct the dispatcher with their own permit);
 *   <li>the envelope names this executor, has not expired, and is a refund through the registered
 *       payments adapter to this executor's registered destination;
 *   <li>every durable record it names exists and matches it exactly ({@link ExecutionChecks}): the
 *       intent's committed bytes, the action's write-once digest and task binding, the ACTIVE task
 *       at the bound version and generation, the assignment, run and workload, the idempotency
 *       record and its downstream key, the held reservation, the latest decision and the current
 *       policy revision, and, when approval was required, the grant consumed by exactly this
 *       attempt and still approved;
 *   <li>the tenant's kill state is live at the bound generation;
 *   <li>the credential provider can supply the payments credential;
 *   <li>re-resolution against the stored contract and the provider's authoritative facts yields the
 *       same targets and the bound resource versions;
 *   <li>the signed grant verifies against the approval envelope rebuilt from that current state (a
 *       valid signature alone is never enough, and a reused claim is never fresh authority);
 *   <li>the database fence re-checks the mutable state under lock, requires this worker's current
 *       outbox claim (owner, fencing token, live lease), and moves the action to DISPATCHING
 *       exactly once.
 * </ol>
 *
 * Only then, after the fence's commit was acknowledged and one last read-only check immediately
 * before the send (the tenant still LIVE at the bound kill generation with a current supervisor
 * lease, the run still ACTIVE; Phase 11), does the adapter send, with the committed downstream key
 * and the bound version as its provider precondition. A fenced request that fails that last check
 * is recorded as a pre-send refusal with no effect. The outcome is recorded with a bounded,
 * sanitized receipt. Nothing before the send contacts the provider except the read-only
 * re-resolution, and that happens only after every durable check passed.
 *
 * <p>Every dispatch starts from an outbox entry the broker's atomic commit enqueued (Phase 9,
 * ADR-0014): {@link #dispatch(DispatchOrder)} claims the named intent's entry, and {@link
 * #dispatchDue(int)} claims due entries and dispatches their stored orders. A refusal before or at
 * the fence gives the claim back; a fenced claim is never given back, since whether its request
 * left is for recovery to decide.
 *
 * <p>A request already on its way to the provider cannot be recalled by a pause, amendment or kill
 * that commits after the last check; the provider's precondition, idempotency key and request
 * deadline are the only downstream fencing it supports (ADR-0013, ADR-0016).
 */
public final class RefundDispatcher implements AutoCloseable {

  public static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
  public static final Duration RESPONSE_TIMEOUT = Duration.ofSeconds(5);

  /**
   * How long a claim is held. Longer than the whole checked dispatch, including the provider's
   * response timeout, so a live worker's lease never lapses before its fence; a lease that lapses
   * after the fence makes the outcome UNKNOWN, never a second send.
   */
  public static final Duration CLAIM_LEASE = Duration.ofSeconds(60);

  /**
   * How long after this executor's fence a refund request may still start executing at the
   * provider. The request carries it as its {@code Request-Deadline}, and the provider refuses a
   * request that reaches execution later, with no effect (Phase 10). Reconciliation treats an
   * absent refund as conclusive only after this window plus a clock-skew margin.
   */
  public static final Duration SEND_WINDOW = Duration.ofSeconds(15);

  private static final Logger LOG = LoggerFactory.getLogger(RefundDispatcher.class);

  private final ExecutorId self;
  private final String worker;
  private final DurableRecordStore records;
  private final DispatchOutbox outbox;
  private final DispatchFence fence;
  private final KillLiveness kill;
  private final GrantVerifier grants;
  private final CredentialProvider credentials;
  private final RegisteredDestination destination;
  private final ConstrainedTransport transport;
  private final RefundAdapter adapter;
  private final RefundTargetResolver resolver;
  private final BooleanSupplier permit;
  private final Clock clock;

  /**
   * Creates the dispatcher.
   *
   * @param self this executor's identity (trusted configuration)
   * @param dataSource the executor's own database role
   * @param kill the mandatory kill-liveness check
   * @param grants pinned grant verification keys
   * @param credentials the executor's credential provider
   * @param approved the one approved payments destination (trusted configuration)
   * @param environment the environment the destination is registered for
   * @param resolver host resolution (the system resolver outside tests)
   * @param permit the platform dispatch guard
   * @param clock the executor's clock
   */
  public RefundDispatcher(
      ExecutorId self,
      DataSource dataSource,
      KillLiveness kill,
      GrantVerifier grants,
      CredentialProvider credentials,
      ApprovedDestination approved,
      Environment environment,
      HostResolver resolver,
      BooleanSupplier permit,
      Clock clock) {
    this.self = Objects.requireNonNull(self, "self");
    this.worker =
        self.value()
            + ".w"
            + HexFormat.of().toHexDigits(UUID.randomUUID().getMostSignificantBits());
    this.records = new DurableRecordStore(Objects.requireNonNull(dataSource, "dataSource"));
    this.outbox = new DispatchOutbox(dataSource);
    this.fence = new DispatchFence(dataSource);
    this.kill = Objects.requireNonNull(kill, "kill liveness is mandatory");
    this.grants = Objects.requireNonNull(grants, "grants");
    this.credentials = Objects.requireNonNull(credentials, "credentials");
    this.destination =
        new RegisteredDestination(approved.id(), DestinationClass.PAYMENT_PROVIDER, environment);
    this.transport =
        new ConstrainedTransport(
            approved,
            Credentials.forTransport(credentials, approved.id()),
            resolver,
            CONNECT_TIMEOUT,
            RESPONSE_TIMEOUT);
    this.adapter = new RefundAdapter(transport, destination, new JdbcCommittedRecords(dataSource));
    this.resolver = new RefundTargetResolver(adapter);
    this.permit = Objects.requireNonNull(permit, "permit");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  public ExecutorId self() {
    return self;
  }

  /**
   * Dispatches one authenticated, strictly parsed order (the internal route): claims the outbox
   * entry of the intent it names, then checks and dispatches it (see the class comment).
   */
  public DispatchResult dispatch(DispatchOrder order) {
    DispatchResult result = claimAndAttempt(order);
    log(order, result);
    return result;
  }

  /**
   * The outbox worker: claims up to {@code limit} due entries for this executor and dispatches each
   * stored order. No running service schedules it until the complete transaction and the kill path
   * are wired (Phases 10 and 11); component tests call it with their own permit.
   */
  public List<DispatchResult> dispatchDue(int limit) {
    if (!permit.getAsBoolean()) {
      return List.of(DispatchResult.Refused.of(DispatchRefusal.DISPATCH_DISABLED));
    }
    List<DispatchOutbox.Pending> due;
    try {
      due = outbox.claimDue(self, worker, CLAIM_LEASE, limit);
    } catch (SQLException | RuntimeException e) {
      return List.of(DispatchResult.Refused.of(DispatchRefusal.STORE_UNAVAILABLE, "CLAIM"));
    }
    List<DispatchResult> results = new ArrayList<>();
    for (DispatchOutbox.Pending pending : due) {
      DispatchOrder order;
      try {
        order = DispatchOrder.parse(pending.order().getBytes(StandardCharsets.UTF_8));
      } catch (ContractViolation e) {
        results.add(
            release(
                pending.claim(),
                DispatchResult.Refused.of(DispatchRefusal.MALFORMED_ORDER, "STORED")));
        continue;
      }
      if (!order.intent().id().value().equals(pending.claim().intentId())) {
        results.add(
            release(
                pending.claim(),
                DispatchResult.Refused.of(DispatchRefusal.ENVELOPE_MISMATCH, "STORED")));
        continue;
      }
      DispatchResult result = attemptClaimed(order, pending.claim());
      log(order, result);
      results.add(result);
    }
    return results;
  }

  private static void log(DispatchOrder order, DispatchResult result) {
    if (result instanceof DispatchResult.Refused refused) {
      LOG.info(
          "dispatch refused: action={} reason={} detail={}",
          order.action().actionId().value(),
          refused.reason(),
          refused.detail());
    } else if (result instanceof DispatchResult.Dispatched dispatched) {
      LOG.info(
          "dispatch finished: action={} outcome={} recorded={}",
          order.action().actionId().value(),
          dispatched.receipt().outcome(),
          dispatched.recorded());
    }
  }

  private DispatchResult claimAndAttempt(DispatchOrder order) {
    Optional<DispatchResult.Refused> refused = preconditions(order);
    if (refused.isPresent()) {
      return refused.get();
    }
    DispatchOutbox.EntryClaim entry;
    try {
      entry = outbox.claim(order.intent().id().value(), self, worker, CLAIM_LEASE);
    } catch (SQLException | RuntimeException e) {
      return DispatchResult.Refused.of(DispatchRefusal.STORE_UNAVAILABLE, "CLAIM");
    }
    return switch (entry) {
      case DispatchOutbox.NotClaimed not -> DispatchResult.Refused.of(not.refusal(), "CLAIM");
      case DispatchOutbox.Claimed claimed -> attemptClaimed(order, claimed.claim());
    };
  }

  /** Dispatches under a held claim; any refusal gives the (unfenced) claim back. */
  private DispatchResult attemptClaimed(DispatchOrder order, DispatchOutbox.Claim claim) {
    DispatchResult result = attempt(order, claim);
    return result instanceof DispatchResult.Refused refused ? release(claim, refused) : result;
  }

  private DispatchResult release(DispatchOutbox.Claim claim, DispatchResult.Refused refused) {
    try {
      outbox.release(claim, refused.reason().name());
    } catch (SQLException | RuntimeException e) {
      // The lease lapses instead; recovery requeues or cancels the entry.
      LOG.info("claim not given back: intent={} reason={}", claim.intentId(), refused.reason());
    }
    return refused;
  }

  /** The platform guard, and the envelope's own executor, expiry, operation and destination. */
  private Optional<DispatchResult.Refused> preconditions(DispatchOrder order) {
    if (!permit.getAsBoolean()) {
      return Optional.of(DispatchResult.Refused.of(DispatchRefusal.DISPATCH_DISABLED));
    }
    return ExecutionChecks.envelope(
        order, self, RefundAdapter.ADAPTER, destination, clock.instant());
  }

  private DispatchResult attempt(DispatchOrder order, DispatchOutbox.Claim claim) {
    ExecutionEnvelope envelope = order.intent().envelope();
    Optional<DispatchResult.Refused> refused = preconditions(order);
    if (refused.isPresent()) {
      return refused.get();
    }
    DurableState state;
    try {
      state = records.load(order);
    } catch (SQLException | RuntimeException e) {
      return DispatchResult.Refused.of(DispatchRefusal.STORE_UNAVAILABLE, "LOAD");
    }
    refused = ExecutionChecks.durable(order, state, self);
    if (refused.isPresent()) {
      return refused.get();
    }
    refused =
        ExecutionChecks.kill(kill.current(envelope.tenant()), envelope.state().killGeneration());
    if (refused.isPresent()) {
      return refused.get();
    }
    if (!credentials.available(destination.id())) {
      return DispatchResult.Refused.of(DispatchRefusal.CREDENTIAL_UNAVAILABLE);
    }

    // Re-resolution: the only provider contact before the fence, and read-only.
    RefundCreateArguments arguments = (RefundCreateArguments) order.action().arguments();
    Resolution<ResolvedRefund> resolution =
        resolver.resolve(
            state.contract().orElseThrow().contract().orElseThrow(),
            state.run().orElseThrow().environment(),
            arguments,
            List.of());
    if (resolution instanceof Resolution.Rejected<ResolvedRefund> rejected) {
      return rejected.reason() == ResolutionRejection.RESOLUTION_UNAVAILABLE
          ? DispatchResult.Refused.of(DispatchRefusal.RESOLUTION_UNAVAILABLE)
          : DispatchResult.Refused.of(DispatchRefusal.SCOPE_REJECTED, rejected.reason().name());
    }
    ResolvedRefund fresh = ((Resolution.Resolved<ResolvedRefund>) resolution).value();
    refused = ExecutionChecks.resolution(order, fresh);
    if (refused.isPresent()) {
      return refused.get();
    }
    if (envelope.grant().isPresent()) {
      SignedGrant signed = state.grant().orElseThrow().signed();
      Decision decision = state.decision().orElseThrow();
      ApprovalEnvelope current =
          ExecutionChecks.currentApprovalEnvelope(
              order,
              fresh,
              decision,
              envelope.state().killGeneration(),
              state.task().orElseThrow().generation(),
              self,
              signed);
      refused = ExecutionChecks.grantSignature(grants, signed, current, self, clock.instant());
      if (refused.isPresent()) {
        return refused.get();
      }
    }

    // The provider deadline is taken before the fence, so it never ends later than the fence's
    // recorded time plus SEND_WINDOW (up to clock skew): reconciliation relies on that bound.
    Instant deadline = clock.instant().plus(SEND_WINDOW);
    // The fence: the ordering point for pauses, amendments, revocations and kills.
    try {
      refused = fence.fence(order.intent().id().value(), self, envelope, claim);
    } catch (SQLException | RuntimeException e) {
      return DispatchResult.Refused.of(DispatchRefusal.STORE_UNAVAILABLE, "FENCE");
    }
    if (refused.isPresent()) {
      return refused.get();
    }
    return send(order, fresh, deadline);
  }

  /**
   * The executor's last check immediately before the send (Phase 11), after the fence committed: a
   * kill, a lapsed kill lease or a run kill that committed after the fence still stops this request
   * here, and the fenced dispatch is recorded as refused before sending (no effect). Only a kill
   * that commits after this check can no longer stop it: that request is in flight, and a local
   * check cannot recall it (ADR-0016).
   */
  private Optional<String> presendBlock(DispatchOrder order) {
    String answer;
    try {
      answer =
          fence.presend(
              order.intent().id().value(), order.intent().envelope().state().killGeneration());
    } catch (SQLException | RuntimeException e) {
      answer = "PRESEND_CHECK_UNAVAILABLE";
    }
    return "CLEAR".equals(answer) ? Optional.empty() : Optional.of(answer);
  }

  private DispatchResult send(DispatchOrder order, ResolvedRefund fresh, Instant deadline) {
    Optional<String> blocked = presendBlock(order);
    if (blocked.isPresent()) {
      // Nothing was sent: the fenced dispatch ends with no effect, recorded as a pre-send refusal.
      OutcomeReceipt refusal =
          build(
              order,
              fresh,
              ExecutionOutcome.FAILED_NO_EFFECT,
              ReceiptSource.EXECUTOR_PRE_SEND_CHECK,
              "PRESEND_" + ProviderReceipts.code(blocked.get()),
              Optional.empty());
      boolean recorded;
      try {
        recorded = fence.record(self, refusal);
      } catch (SQLException | RuntimeException e) {
        recorded = false;
      }
      // Unrecorded, it is UNKNOWN to everyone else; reconciliation then finds no refund.
      return new DispatchResult.Dispatched(
          recorded ? refusal : withOutcome(refusal, ExecutionOutcome.UNKNOWN), recorded, false);
    }
    RefundAdapter.Outcome outcome;
    try {
      outcome = adapter.send(order.action(), fresh, Optional.of(deadline));
    } catch (RuntimeException e) {
      // The adapter classifies every transport result; anything thrown here may follow a send.
      outcome = new RefundAdapter.Unknown("EXECUTOR_FAULT");
    }
    OutcomeReceipt receipt = receipt(order, fresh, outcome);
    boolean replayed = outcome instanceof RefundAdapter.Succeeded ok && ok.replayed();
    boolean recorded;
    try {
      recorded = fence.record(self, receipt);
    } catch (SQLException | RuntimeException e) {
      recorded = false;
    }
    if (!recorded) {
      // The outcome is not durable: whoever asked must treat it as UNKNOWN and reconcile.
      return new DispatchResult.Dispatched(
          withOutcome(receipt, ExecutionOutcome.UNKNOWN), false, replayed);
    }
    if (outcome instanceof RefundAdapter.Accepted accepted) {
      // The effect is pending at the provider: its job is recorded durably (id, cancellability,
      // deadline, owner). If this fails, reconciliation finds the job by the committed key.
      try {
        fence.recordJob(
            order.intent().id().value(),
            accepted.jobId(),
            accepted.cancellable(),
            accepted.deadline());
      } catch (SQLException | RuntimeException e) {
        LOG.info("provider job not recorded: intent={}", order.intent().id().value());
      }
    }
    return new DispatchResult.Dispatched(receipt, true, replayed);
  }

  private OutcomeReceipt receipt(
      DispatchOrder order, ResolvedRefund fresh, RefundAdapter.Outcome outcome) {
    ExecutionOutcome result;
    ReceiptSource source = ReceiptSource.PROVIDER_RESPONSE;
    Optional<ExternalRef> correlation = Optional.empty();
    String reason;
    switch (outcome) {
      case RefundAdapter.Succeeded ok -> {
        result = ExecutionOutcome.SUCCEEDED;
        correlation = Optional.of(ok.refundId());
        reason = ok.replayed() ? "PROVIDER_REPLAYED" : "PROVIDER_CONFIRMED";
      }
      case RefundAdapter.Accepted accepted -> {
        // Accepted is not an established effect: it may still fail. UNKNOWN until reconciled.
        result = ExecutionOutcome.UNKNOWN;
        correlation = Optional.of(accepted.refundId());
        reason = "PROVIDER_ACCEPTED_ASYNC";
      }
      case RefundAdapter.NoEffect none -> {
        result = ExecutionOutcome.FAILED_NO_EFFECT;
        reason = ProviderReceipts.code(none.reason());
      }
      case RefundAdapter.Unknown unknown -> {
        result = ExecutionOutcome.UNKNOWN;
        reason = ProviderReceipts.code(unknown.reason());
      }
      case RefundAdapter.Refused adapterRefused -> {
        result = ExecutionOutcome.FAILED_NO_EFFECT;
        source = ReceiptSource.EXECUTOR_PRE_SEND_CHECK;
        reason = adapterRefused.reason().name();
      }
    }
    return build(order, fresh, result, source, reason, correlation);
  }

  private OutcomeReceipt build(
      DispatchOrder order,
      ResolvedRefund fresh,
      ExecutionOutcome result,
      ReceiptSource source,
      String reason,
      Optional<ExternalRef> correlation) {
    Digest providerReceipt =
        Digests.of(
            DigestDomain.PROVIDER_RECEIPT,
            ProviderReceipts.sanitized(order, fresh, result, reason, correlation));
    return new OutcomeReceipt(
        new ReceiptId("rcp-" + UUID.randomUUID()),
        order.intent().id(),
        order.action().actionId(),
        order.action().actionDigest(),
        order.intent().envelope().tenant(),
        order.intent().envelope().task(),
        order.intent().envelope().state().taskLifecycleGeneration(),
        result,
        source,
        correlation,
        Optional.of(providerReceipt),
        Optional.empty(),
        now());
  }

  private OutcomeReceipt withOutcome(OutcomeReceipt receipt, ExecutionOutcome outcome) {
    if (receipt.outcome() == outcome) {
      return receipt;
    }
    return new OutcomeReceipt(
        receipt.id(),
        receipt.intent(),
        receipt.actionId(),
        receipt.actionDigest(),
        receipt.tenant(),
        receipt.task(),
        receipt.lifecycleGeneration(),
        outcome,
        ReceiptSource.PROVIDER_RESPONSE,
        receipt.providerCorrelation(),
        receipt.providerReceiptDigest(),
        receipt.measured(),
        receipt.recordedAt());
  }

  private Instant now() {
    return clock.instant().truncatedTo(ChronoUnit.MILLIS);
  }

  @Override
  public void close() {
    transport.close();
  }

  /** Identifies the executor and destination; never the credential or its provider's state. */
  @Override
  public String toString() {
    return "RefundDispatcher[" + self.value() + ", " + destination.id().value() + "]";
  }

  /** The bounded, sanitized provider receipt: identifiers and amounts only, never a raw body. */
  static final class ProviderReceipts {

    private static final java.util.regex.Pattern CODE =
        java.util.regex.Pattern.compile("[A-Z][A-Z0-9_]{1,63}");

    private ProviderReceipts() {}

    /**
     * A provider-supplied reason is kept only if it has the shape of a stable code; anything else
     * (free text, an echoed header, a long value) is replaced, so provider content can never carry
     * credential material into a receipt, a log or a response.
     */
    static String code(String reason) {
      return reason != null && CODE.matcher(reason).matches() ? reason : "PROVIDER_REJECTED";
    }

    static JsonObject sanitized(
        DispatchOrder order,
        ResolvedRefund fresh,
        ExecutionOutcome outcome,
        String reason,
        Optional<ExternalRef> correlation) {
      RefundCreateArguments arguments = (RefundCreateArguments) order.action().arguments();
      JsonObject.Builder body =
          JsonObject.builder()
              .put("schema_version", "fuzegate.provider-receipt.v1")
              .put("adapter", RefundAdapter.ADAPTER.value())
              .put("operation", order.action().operation().wire())
              .put("intent_id", order.intent().id().value())
              .put("outcome", outcome.wire())
              .put("reason", reason)
              .put("order_id", fresh.snapshot().order().value())
              .put("payment_id", fresh.snapshot().payment().value())
              .put("amount_minor", arguments.amount().minorUnits())
              .put("currency", arguments.amount().currency())
              .put("order_version", fresh.snapshot().orderVersion());
      correlation.ifPresent(c -> body.put("provider_correlation_id", c.value()));
      return body.build();
    }
  }
}
