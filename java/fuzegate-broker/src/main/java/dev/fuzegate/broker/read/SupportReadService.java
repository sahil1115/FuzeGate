package dev.fuzegate.broker.read;

import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.broker.policy.Authorities;
import dev.fuzegate.broker.release.AgentReleaseChecks;
import dev.fuzegate.broker.release.ReleaseRecords;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.broker.task.TaskAssignments.CurrentTask;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.SupportReadArguments;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.read.SupportReadData;
import dev.fuzegate.contracts.read.SupportReadEnvelope;
import dev.fuzegate.contracts.read.SupportReadResult;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.release.RunLabel;
import dev.fuzegate.domain.task.TaskReferenceResolver;
import dev.fuzegate.domain.task.TaskScope;
import dev.fuzegate.domain.task.TaskScope.ReadTarget;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.policy.decision.PolicyDecisionPoint;
import dev.fuzegate.policy.decision.PolicyReason;
import dev.fuzegate.policy.decision.PolicyRequest;
import dev.fuzegate.policy.decision.Target;
import dev.fuzegate.policy.decision.TaskState;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The support.read pipeline, in order: trusted task resolution (the caller's task_ref is only a
 * hint), then the Phase 4 policy decision point (task state, version, environment, run
 * authorization, operation and resource scope; principal and workload authority; the signed company
 * Cedar policy and obligations), then the credential-owning executor. Only an unconditional ALLOW
 * proceeds. Every step fails closed and every decision is recorded with the bundle digest and
 * revision that decided it. Budgets (Phase 6) are not part of this path.
 *
 * <p>Phase 12: before anything read is returned, the run's sensitivity label is raised from what
 * was actually served (ticket and order text raise untrusted content, support content and personal
 * data of the task's customers; a typed reference raises nothing). If the label cannot be raised,
 * nothing read is returned: a run never holds data its label does not show.
 */
public final class SupportReadService {

  /**
   * The HTTP-level answer.
   *
   * @param status HTTP status
   * @param code error code (sanitized) when not 200
   * @param body success body when 200
   */
  public record Answer(int status, Optional<String> code, Optional<JsonObject> body) {
    static Answer ok(JsonObject body) {
      return new Answer(200, Optional.empty(), Optional.of(body));
    }

    static Answer error(int status, String code) {
      return new Answer(status, Optional.of(code), Optional.empty());
    }
  }

  private final TaskAssignments tasks;
  private final Authorities authorities;
  private final PolicyDecisionPoint policy;
  private final SupportReads executor;
  private final ReleaseRecords labels;
  private final AgentReleaseChecks release;
  private final AccessRecords records;
  private final Clock clock;

  public SupportReadService(
      TaskAssignments tasks,
      Authorities authorities,
      PolicyDecisionPoint policy,
      SupportReads executor,
      AccessRecords records,
      ReleaseRecords labels,
      AgentReleaseChecks release,
      Clock clock) {
    this.tasks = tasks;
    this.authorities = authorities;
    this.policy = policy;
    this.executor = executor;
    this.records = records;
    this.labels = labels;
    this.release = java.util.Objects.requireNonNull(release, "current response release check");
    this.clock = clock;
  }

  public Answer read(AuthenticatedRun run, ActionProposal proposal) {
    Instant now = clock.instant();
    SupportReadArguments args = (SupportReadArguments) proposal.arguments();
    ResourceKind kind = args.ticketId().isPresent() ? ResourceKind.TICKET : ResourceKind.ORDER;
    ResourceId resource = args.ticketId().or(args::orderId).orElseThrow();
    Digest digest = proposal.requestDigest();

    Map<dev.fuzegate.contracts.model.TaskId, CurrentTask> loaded = new HashMap<>();
    TaskReferenceResolver.Resolution resolution =
        TaskReferenceResolver.resolve(
            proposal.taskRef(),
            run.context(),
            tasks.bindingsFor(run),
            id -> {
              Optional<CurrentTask> current = tasks.current(run.tenant(), id);
              current.ifPresent(c -> loaded.put(id, c));
              return current.map(CurrentTask::snapshot);
            },
            now);
    TaskState taskState;
    Optional<TaskBindingRef> bound = Optional.empty();
    Optional<Long> generation = Optional.empty();
    Optional<TaskContract> contract = Optional.empty();
    if (resolution instanceof TaskReferenceResolver.Resolved resolved) {
      CurrentTask current = loaded.get(resolved.binding().taskId());
      taskState =
          new TaskState.Bound(
              resolved.binding(),
              resolved.lifecycleGeneration(),
              current.snapshot(),
              current.contract());
      bound = Optional.of(resolved.binding());
      generation = Optional.of(resolved.lifecycleGeneration());
      contract = Optional.of(current.contract());
    } else {
      taskState = new TaskState.Unresolved(((TaskReferenceResolver.Rejected) resolution).reason());
    }
    Recorder recorder = new Recorder(run, proposal, digest, bound, generation, kind, resource, now);

    // Company policy, task scope and principal/workload/delegation authority must all permit.
    PolicyDecision decision =
        policy.decide(
            new PolicyRequest(
                run.context(),
                CapabilityRegistry.SUPPORT_ADAPTER,
                Operation.SUPPORT_READ,
                new Target(kind, resource, Optional.empty(), Optional.empty()),
                taskState,
                authorities.load(run),
                List.of(),
                now));
    if (decision.denied()) {
      recorder.record(AccessRecords.Outcome.DENIED, decision.reason().name(), decision.policy());
      return Answer.error(decision.reason().status(), decision.reason().agentFacingCode());
    }
    if (!decision.allowedWithoutObligations()) {
      // Reads cannot satisfy approval or release obligations before Phases 7 and 12.
      PolicyReason unsatisfiable = PolicyReason.OBLIGATION_UNSATISFIABLE;
      recorder.record(AccessRecords.Outcome.DENIED, unsatisfiable.name(), decision.policy());
      return Answer.error(unsatisfiable.status(), unsatisfiable.agentFacingCode());
    }
    // The decision point admitted the target; this recomputes the customers the provider must
    // confirm ownership against (a pure function of the same trusted contract).
    Optional<ReadTarget> target = TaskScope.admitRead(contract.orElseThrow(), kind, resource);
    if (target.isEmpty()) {
      recorder.record(
          AccessRecords.Outcome.DENIED,
          PolicyReason.TASK_SCOPE_VIOLATION.name(),
          decision.policy());
      return Answer.error(403, PolicyReason.TASK_SCOPE_VIOLATION.agentFacingCode());
    }
    TaskBindingRef binding = bound.orElseThrow();

    SupportReadEnvelope envelope =
        new SupportReadEnvelope(
            proposal.requestId(),
            digest,
            run.tenant(),
            run.workload(),
            run.run(),
            run.principal(),
            binding,
            generation.orElseThrow(),
            kind,
            resource,
            List.copyOf(target.get().allowedCustomers()),
            args.fields());
    ExecutorClient.Result result = executor.read(envelope);
    return switch (result) {
      case ExecutorClient.Served served -> {
        if (served.data().resourceKind() != kind
            || !served.data().resourceId().equals(resource)
            || !args.fields().containsAll(servedFields(served.data()))) {
          recorder.record(AccessRecords.Outcome.FAILED, "READ_RESULT_MISMATCH", decision.policy());
          yield Answer.error(502, "READ_FAILED");
        }
        RunLabel added =
            RunLabel.forRead(kind, servedFields(served.data()), target.get().allowedCustomers());
        try {
          if (!added.equals(RunLabel.EMPTY)) {
            labels.raise(
                run.tenant(), run.run(), added, "SUPPORT_READ", proposal.requestId().value());
          }
        } catch (SQLException | RuntimeException e) {
          recorder.record(AccessRecords.Outcome.FAILED, "LABEL_NOT_RAISED", decision.policy());
          yield Answer.error(503, "SERVICE_UNAVAILABLE");
        }
        Optional<String> withheld = release.read(run, envelope, served.data().toJson(), added);
        if (withheld.isPresent()) {
          recorder.record(AccessRecords.Outcome.DENIED, withheld.get(), decision.policy());
          boolean unavailable = withheld.get().contains("UNAVAILABLE");
          yield Answer.error(
              unavailable ? 503 : 403, unavailable ? "RELEASE_HELD" : "RELEASE_DENIED");
        }
        String recordId =
            recorder.record(AccessRecords.Outcome.SERVED, "SERVED", decision.policy());
        yield Answer.ok(
            new SupportReadResult(proposal.requestId(), recordId, binding.taskId(), served.data())
                .toJson());
      }
      case ExecutorClient.NotFound notFound -> {
        recorder.record(AccessRecords.Outcome.DENIED, "RESOURCE_NOT_FOUND", decision.policy());
        yield Answer.error(404, "RESOURCE_NOT_FOUND");
      }
      case ExecutorClient.Failed failed -> {
        recorder.record(AccessRecords.Outcome.FAILED, failed.reason(), decision.policy());
        yield Answer.error(502, "READ_FAILED");
      }
    };
  }

  /** The fields a served read actually returned (a typed reference returns no raw value). */
  static List<SupportField> servedFields(SupportReadData data) {
    List<SupportField> fields = new java.util.ArrayList<>();
    data.ticketSummary().ifPresent(v -> fields.add(SupportField.TICKET_SUMMARY));
    data.ticketMessages().ifPresent(v -> fields.add(SupportField.TICKET_MESSAGES));
    data.orderStatus().ifPresent(v -> fields.add(SupportField.ORDER_STATUS));
    data.orderItems().ifPresent(v -> fields.add(SupportField.ORDER_ITEMS));
    data.refundableRemaining().ifPresent(v -> fields.add(SupportField.ORDER_REFUNDABLE_REMAINING));
    data.customerDisplayName().ifPresent(v -> fields.add(SupportField.CUSTOMER_DISPLAY_NAME));
    data.customerDisplayNameRef()
        .ifPresent(v -> fields.add(SupportField.CUSTOMER_DISPLAY_NAME_REF));
    data.paymentInstrumentRef()
        .ifPresent(v -> fields.add(SupportField.ORDER_PAYMENT_INSTRUMENT_REF));
    return fields;
  }

  /** Records one decision about this request. */
  private final class Recorder {
    private final AuthenticatedRun run;
    private final ActionProposal proposal;
    private final Digest digest;
    private final Optional<TaskBindingRef> bound;
    private final Optional<Long> generation;
    private final ResourceKind kind;
    private final ResourceId resource;
    private final Instant now;

    Recorder(
        AuthenticatedRun run,
        ActionProposal proposal,
        Digest digest,
        Optional<TaskBindingRef> bound,
        Optional<Long> generation,
        ResourceKind kind,
        ResourceId resource,
        Instant now) {
      this.run = run;
      this.proposal = proposal;
      this.digest = digest;
      this.bound = bound;
      this.generation = generation;
      this.kind = kind;
      this.resource = resource;
      this.now = now;
    }

    String record(AccessRecords.Outcome outcome, String reason, Optional<PolicyRef> policyRef) {
      return records.append(
          new AccessRecords.Entry(
              run,
              Operation.SUPPORT_READ,
              proposal.requestId(),
              digest,
              bound,
              generation,
              Optional.of(kind),
              Optional.of(resource),
              outcome,
              reason,
              policyRef),
          now);
    }
  }
}
