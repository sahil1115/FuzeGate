package dev.fuzegate.executor.dispatch;

import dev.fuzegate.adapters.reply.ReplyResolver;
import dev.fuzegate.adapters.reply.ReplySinkAdapter;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.action.ResourceVersion;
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
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.Quantity;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReceiptId;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.budget.ReservationPlanner;
import dev.fuzegate.domain.release.ReleaseRefusal;
import dev.fuzegate.domain.release.ReplyRenderer;
import dev.fuzegate.domain.release.ReplyTemplates;
import dev.fuzegate.domain.release.ResolvedReply;
import dev.fuzegate.domain.release.TypedReference;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.executor.credential.Credentials;
import dev.fuzegate.executor.kill.KillLiveness;
import dev.fuzegate.executor.release.ReleaseGate;
import dev.fuzegate.executor.release.ReleaseStore;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The credential-owning executor's {@code customer.reply} release (Phase 12). A reply is released
 * only when, in this order:
 *
 * <ol>
 *   <li>the platform guard permits dispatch, and the envelope names this executor, is unexpired and
 *       is a reply through the registered sink ({@link ExecutionChecks#envelope});
 *   <li>every durable record the envelope names matches it ({@link ExecutionChecks#durable}), the
 *       kill state is live at the bound generation with a current lease, and a sink credential is
 *       available;
 *   <li>re-resolution from authoritative records yields the same ticket, recipient, sink, orders
 *       and references at the bound versions, and the grant (when required) verifies against the
 *       approval envelope rebuilt from that state;
 *   <li>the complete message is rendered into a buffer, and the release checks pass on that buffer
 *       ({@link ReleaseGate}: label, data class and destination, own subject, trifecta,
 *       declassification, inert content, canaries, detectors, no risk above the approved one);
 *   <li>the release is admitted under the tenant's cumulative egress windows;
 *   <li>the database fence moves the action to DISPATCHING, and the pre-send check (kill, lease,
 *       task, run, release tripwire) passes immediately before the send.
 * </ol>
 *
 * Only then does the sink receive the whole buffered message, once, under the committed key and the
 * bound ticket and contact versions. There is no streaming and no partial send: until the send, the
 * only provider contact is the read-only re-resolution, which carries no content. A canary found at
 * step 4 records a tripwire for the supervisor, which contains the run.
 */
public final class ReplyDispatcher implements AutoCloseable {

  public static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
  public static final Duration RESPONSE_TIMEOUT = Duration.ofSeconds(5);
  public static final Duration CLAIM_LEASE = RefundDispatcher.CLAIM_LEASE;
  public static final Duration SEND_WINDOW = RefundDispatcher.SEND_WINDOW;

  private static final Logger LOG = LoggerFactory.getLogger(ReplyDispatcher.class);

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
  private final ReplySinkAdapter adapter;
  private final ReplyResolver resolver;
  private final ReleaseGate gate;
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
   * @param approved the one approved reply-sink destination (trusted configuration)
   * @param environment the environment the sink is registered for
   * @param resolver host resolution (the system resolver outside tests)
   * @param gate the release checks
   * @param permit the platform dispatch guard
   * @param clock the executor's clock
   */
  public ReplyDispatcher(
      ExecutorId self,
      DataSource dataSource,
      KillLiveness kill,
      GrantVerifier grants,
      CredentialProvider credentials,
      ApprovedDestination approved,
      Environment environment,
      HostResolver resolver,
      ReleaseGate gate,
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
        new RegisteredDestination(approved.id(), DestinationClass.CUSTOMER_CHANNEL, environment);
    this.transport =
        new ConstrainedTransport(
            approved,
            Credentials.forTransport(credentials, approved.id()),
            resolver,
            CONNECT_TIMEOUT,
            RESPONSE_TIMEOUT);
    this.adapter =
        new ReplySinkAdapter(transport, destination, new JdbcCommittedRecords(dataSource));
    this.gate = Objects.requireNonNull(gate, "gate");
    this.resolver = new ReplyResolver(adapter, gate.store());
    this.permit = Objects.requireNonNull(permit, "permit");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  public ExecutorId self() {
    return self;
  }

  public ReplySinkAdapter adapter() {
    return adapter;
  }

  public ReplyResolver resolver() {
    return resolver;
  }

  /** Dispatches one authenticated, strictly parsed order (claims its outbox entry first). */
  public DispatchResult dispatch(DispatchOrder order) {
    Optional<DispatchResult.Refused> refused = preconditions(order);
    DispatchResult result;
    if (refused.isPresent()) {
      result = refused.get();
    } else {
      DispatchOutbox.EntryClaim entry;
      try {
        entry = outbox.claim(order.intent().id().value(), self, worker, CLAIM_LEASE);
      } catch (SQLException | RuntimeException e) {
        entry = null;
      }
      result =
          switch (entry) {
            case null -> DispatchResult.Refused.of(DispatchRefusal.STORE_UNAVAILABLE, "CLAIM");
            case DispatchOutbox.NotClaimed not -> DispatchResult.Refused.of(not.refusal(), "CLAIM");
            case DispatchOutbox.Claimed claimed -> attemptClaimed(order, claimed.claim());
          };
    }
    log(order, result);
    return result;
  }

  /** The outbox worker for this executor's reply entries. */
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
          "reply refused: action={} reason={} detail={}",
          order.action().actionId().value(),
          refused.reason(),
          refused.detail());
    } else if (result instanceof DispatchResult.Dispatched dispatched) {
      LOG.info(
          "reply finished: action={} outcome={} recorded={}",
          order.action().actionId().value(),
          dispatched.receipt().outcome(),
          dispatched.recorded());
    }
  }

  private DispatchResult attemptClaimed(DispatchOrder order, DispatchOutbox.Claim claim) {
    DispatchResult result = attempt(order, claim);
    return result instanceof DispatchResult.Refused refused ? release(claim, refused) : result;
  }

  private DispatchResult release(DispatchOutbox.Claim claim, DispatchResult.Refused refused) {
    try {
      outbox.release(claim, refused.reason().name());
    } catch (SQLException | RuntimeException e) {
      LOG.info("claim not given back: intent={} reason={}", claim.intentId(), refused.reason());
    }
    return refused;
  }

  private Optional<DispatchResult.Refused> preconditions(DispatchOrder order) {
    if (!permit.getAsBoolean()) {
      return Optional.of(DispatchResult.Refused.of(DispatchRefusal.DISPATCH_DISABLED));
    }
    return ExecutionChecks.envelope(
        order,
        self,
        Operation.CUSTOMER_REPLY,
        ReplySinkAdapter.ADAPTER,
        destination,
        clock.instant());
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

    // Re-resolution from authoritative records: read-only, and carries no content.
    TaskContract contract = state.contract().orElseThrow().contract().orElseThrow();
    CustomerReplyArguments arguments = (CustomerReplyArguments) order.action().arguments();
    ReplyResolver.Outcome outcome =
        resolver.resolve(
            contract,
            state.run().orElseThrow().environment(),
            order.action().identity().run(),
            arguments,
            clock.instant());
    ReplyResolver.Resolved fresh;
    switch (outcome) {
      case ReplyResolver.ScopeRejected r -> {
        return r.reason() == ResolutionRejection.RESOLUTION_UNAVAILABLE
            ? DispatchResult.Refused.of(DispatchRefusal.RESOLUTION_UNAVAILABLE)
            : DispatchResult.Refused.of(DispatchRefusal.SCOPE_REJECTED, r.reason().name());
      }
      case ReplyResolver.ReleaseRejected r -> {
        return DispatchResult.Refused.of(DispatchRefusal.RELEASE_DENIED, r.reason().name());
      }
      case ReplyResolver.Resolved r -> fresh = r;
    }
    ResolvedReply reply = fresh.reply();
    if (!reply.matches(order.action())) {
      return DispatchResult.Refused.of(DispatchRefusal.SCOPE_CHANGED);
    }
    if (!Set.copyOf(reply.resourceVersions())
        .equals(Set.copyOf(envelope.state().resourceVersions()))) {
      return DispatchResult.Refused.of(DispatchRefusal.TARGET_VERSION_STALE);
    }
    Decision decision = state.decision().orElseThrow();
    if (envelope.grant().isPresent()) {
      SignedGrant signed = state.grant().orElseThrow().signed();
      List<ResourceVersion> versions = reply.resourceVersions();
      ApprovalEnvelope current =
          ExecutionChecks.currentApprovalEnvelope(
              order,
              versions,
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

    // The complete message, in memory; then every release check on exactly these bytes.
    ReplyRenderer.Rendered message;
    try {
      Map<String, TypedReference> handles = new HashMap<>();
      for (ResolvedReply.Reference ref : reply.references()) {
        handles.put(ref.reference(), gate.store().reference(ref.reference()).orElseThrow());
      }
      ReplyTemplates.Bound bound =
          ((ReplyTemplates.BoundOk) ReplyTemplates.bind(arguments)).bound();
      switch (ReplyRenderer.render(bound, ReplyResolver.referenceValues(fresh, handles))) {
        case ReplyRenderer.Refused r -> {
          return DispatchResult.Refused.of(DispatchRefusal.RELEASE_DENIED, r.reason().name());
        }
        case ReplyRenderer.Ok ok -> message = ok.rendered();
      }
    } catch (RuntimeException e) {
      return DispatchResult.Refused.of(DispatchRefusal.RELEASE_HELD, "RENDER_UNAVAILABLE");
    }
    ReleaseGate.Clear clear;
    switch (gate.check(
        order.action(), reply, contract, message, decision.riskRevision(), envelope.state())) {
      case ReleaseGate.Refused r -> {
        return DispatchResult.Refused.of(refusal(r.reason()), r.reason().name());
      }
      case ReleaseGate.Clear c -> clear = c;
    }

    // Cumulative egress: admitted and logged under the tenant's limits lock.
    ReleaseStore.Admission admission;
    try {
      admission =
          gate.store()
              .admit(
                  new ReleaseStore.Release(
                      envelope.tenant(),
                      order.action().identity().run(),
                      envelope.task().taskId(),
                      contract.lineage().root(),
                      order.action().actionId(),
                      order.intent().id().value(),
                      destination.id(),
                      ReservationPlanner.recipientDigest(
                          order.action(), new ExternalRef(reply.recipient().value())),
                      clear.content(),
                      message.size(),
                      clear.sensitive()));
    } catch (SQLException | RuntimeException e) {
      return DispatchResult.Refused.of(DispatchRefusal.STORE_UNAVAILABLE, "EGRESS");
    }
    switch (admission) {
      case ReleaseStore.BindingMismatch _ -> {
        return DispatchResult.Refused.of(DispatchRefusal.RELEASE_DENIED, "EGRESS_BINDING_CHANGED");
      }
      case ReleaseStore.Exceeded x -> {
        return DispatchResult.Refused.of(DispatchRefusal.EGRESS_LIMIT_EXCEEDED, x.window().name());
      }
      case ReleaseStore.NoLimits _ -> {
        return DispatchResult.Refused.of(DispatchRefusal.RELEASE_DENIED, "NO_EGRESS_LIMITS");
      }
      case ReleaseStore.Admitted _ -> {
        // continue
      }
    }

    Instant deadline = clock.instant().plus(SEND_WINDOW);
    try {
      refused = fence.fence(order.intent().id().value(), self, envelope, claim);
    } catch (SQLException | RuntimeException e) {
      return DispatchResult.Refused.of(DispatchRefusal.STORE_UNAVAILABLE, "FENCE");
    }
    if (refused.isPresent()) {
      return refused.get();
    }
    return send(order, reply, contract, message, clear.content(), deadline);
  }

  /** How a release-check refusal is reported (permanent unless the dependency may recover). */
  static DispatchRefusal refusal(ReleaseRefusal reason) {
    return switch (reason) {
      case CANARY_DETECTED -> DispatchRefusal.CANARY_DETECTED;
      case TRIPWIRE_OPEN -> DispatchRefusal.RELEASE_TRIPWIRE;
      case EGRESS_LIMIT_EXCEEDED -> DispatchRefusal.EGRESS_LIMIT_EXCEEDED;
      case CLASSIFIER_REQUIRED_UNAVAILABLE, LABEL_UNAVAILABLE -> DispatchRefusal.RELEASE_HELD;
      default -> DispatchRefusal.RELEASE_DENIED;
    };
  }

  private DispatchResult send(
      DispatchOrder order,
      ResolvedReply reply,
      TaskContract contract,
      ReplyRenderer.Rendered message,
      Digest content,
      Instant deadline) {
    // Detectors/admission/fencing may have taken time: re-read reference values and current
    // declassification and label inputs before the first sink byte, using the committed binding.
    ReplyResolver.Outcome latest =
        resolver.resolve(
            contract,
            destination.environment(),
            order.action().identity().run(),
            reply.arguments(),
            clock.instant());
    String blocked = "REPLY_BINDING_CHANGED";
    if (latest instanceof ReplyResolver.Resolved resolved) {
      blocked =
          gate.currentBinding(
                  order.action(),
                  resolved.reply(),
                  message,
                  order.intent().envelope().state(),
                  order.intent().envelope().tenant(),
                  order.action().identity().run())
              .map(r -> r.reason().name())
              .orElse("CLEAR");
    }
    try {
      if ("CLEAR".equals(blocked))
        blocked =
            fence.presend(
                order.intent().id().value(), order.intent().envelope().state().killGeneration());
    } catch (SQLException | RuntimeException e) {
      blocked = "PRESEND_CHECK_UNAVAILABLE";
    }
    if (!"CLEAR".equals(blocked)) {
      OutcomeReceipt refusal =
          build(
              order,
              reply,
              ExecutionOutcome.FAILED_NO_EFFECT,
              ReceiptSource.EXECUTOR_PRE_SEND_CHECK,
              "PRESEND_" + RefundDispatcher.ProviderReceipts.code(blocked),
              Optional.empty(),
              content,
              0);
      return recorded(refusal, false);
    }
    ReplySinkAdapter.Outcome outcome;
    try {
      outcome = adapter.send(order.action(), reply, message, Optional.of(deadline));
    } catch (RuntimeException e) {
      outcome = new ReplySinkAdapter.Unknown("EXECUTOR_FAULT");
    }
    OutcomeReceipt receipt =
        switch (outcome) {
          case ReplySinkAdapter.Delivered d ->
              build(
                  order,
                  reply,
                  ExecutionOutcome.SUCCEEDED,
                  ReceiptSource.PROVIDER_RESPONSE,
                  d.replayed() ? "PROVIDER_REPLAYED" : "PROVIDER_CONFIRMED",
                  Optional.of(d.reply()),
                  content,
                  d.bytes());
          case ReplySinkAdapter.NoEffect n ->
              build(
                  order,
                  reply,
                  ExecutionOutcome.FAILED_NO_EFFECT,
                  ReceiptSource.PROVIDER_RESPONSE,
                  RefundDispatcher.ProviderReceipts.code(n.reason()),
                  Optional.empty(),
                  content,
                  0);
          case ReplySinkAdapter.Unknown u ->
              build(
                  order,
                  reply,
                  ExecutionOutcome.UNKNOWN,
                  ReceiptSource.PROVIDER_RESPONSE,
                  RefundDispatcher.ProviderReceipts.code(u.reason()),
                  Optional.empty(),
                  content,
                  0);
          case ReplySinkAdapter.Refused r ->
              build(
                  order,
                  reply,
                  ExecutionOutcome.FAILED_NO_EFFECT,
                  ReceiptSource.EXECUTOR_PRE_SEND_CHECK,
                  r.reason().name(),
                  Optional.empty(),
                  content,
                  0);
        };
    return recorded(receipt, outcome instanceof ReplySinkAdapter.Delivered d && d.replayed());
  }

  private DispatchResult recorded(OutcomeReceipt receipt, boolean replayed) {
    boolean recorded;
    try {
      recorded = fence.record(self, receipt);
    } catch (SQLException | RuntimeException e) {
      recorded = false;
    }
    if (!recorded) {
      // Not durable: whoever asked must treat it as UNKNOWN and reconcile by key.
      return new DispatchResult.Dispatched(unknown(receipt), false, replayed);
    }
    return new DispatchResult.Dispatched(receipt, true, replayed);
  }

  private OutcomeReceipt build(
      DispatchOrder order,
      ResolvedReply reply,
      ExecutionOutcome result,
      ReceiptSource source,
      String reason,
      Optional<ExternalRef> correlation,
      Digest content,
      long bytes) {
    JsonObject.Builder sanitized =
        JsonObject.builder()
            .put("schema_version", "fuzegate.provider-receipt.v1")
            .put("adapter", ReplySinkAdapter.ADAPTER.value())
            .put("operation", order.action().operation().wire())
            .put("intent_id", order.intent().id().value())
            .put("outcome", result.wire())
            .put("reason", reason)
            .put("ticket_id", reply.ticket().value())
            .put("recipient", reply.recipient().value())
            .put("content_digest", content.value())
            .put("bytes", bytes);
    correlation.ifPresent(c -> sanitized.put("provider_correlation_id", c.value()));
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
        Optional.of(Digests.of(DigestDomain.PROVIDER_RECEIPT, sanitized.build())),
        result == ExecutionOutcome.SUCCEEDED
            ? Optional.of(new Quantity(QuantityUnit.BYTES, bytes, Optional.empty()))
            : Optional.empty(),
        clock.instant().truncatedTo(ChronoUnit.MILLIS));
  }

  private static OutcomeReceipt unknown(OutcomeReceipt r) {
    if (r.outcome() == ExecutionOutcome.UNKNOWN) {
      return r;
    }
    return new OutcomeReceipt(
        r.id(),
        r.intent(),
        r.actionId(),
        r.actionDigest(),
        r.tenant(),
        r.task(),
        r.lifecycleGeneration(),
        ExecutionOutcome.UNKNOWN,
        ReceiptSource.PROVIDER_RESPONSE,
        r.providerCorrelation(),
        r.providerReceiptDigest(),
        r.measured(),
        r.recordedAt());
  }

  @Override
  public void close() {
    transport.close();
  }

  @Override
  public String toString() {
    return "ReplyDispatcher[" + self.value() + ", " + destination.id().value() + "]";
  }
}
