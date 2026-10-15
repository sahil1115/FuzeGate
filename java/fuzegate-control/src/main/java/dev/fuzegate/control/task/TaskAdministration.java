package dev.fuzegate.control.task;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ChangeRequestId;
import dev.fuzegate.contracts.model.ChangeRequestStatus;
import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.TaskChangeRequest;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.control.human.HumanDirectory;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.store.Sql;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.domain.action.IllegalTransitionException;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.approval.ApprovalRules;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.domain.approval.TypedConfirmation;
import dev.fuzegate.domain.task.TaskLifecycle;
import dev.fuzegate.domain.task.TaskTransitionContext;
import dev.fuzegate.domain.task.admin.ContractChange;
import dev.fuzegate.domain.task.admin.DraftAssessment;
import dev.fuzegate.domain.task.admin.DraftAssessment.Clarification;
import dev.fuzegate.domain.task.admin.TaskDraftProposal;
import dev.fuzegate.domain.task.admin.TaskImpact;
import dev.fuzegate.domain.task.admin.TaskReviewRequirement;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.domain.task.admin.TemplateBounds;
import java.sql.Array;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Trusted task creation, activation and change review (TINV-04, TINV-06, TINV-09, TINV-10).
 *
 * <ul>
 *   <li>Drafts: anyone authenticated may propose; a model's output is recorded as a model draft.
 *       Missing or ambiguous effect, target or environment facts are listed for clarification; only
 *       a human clarifies. A complete draft becomes a DRAFT contract version, which carries no
 *       authority.
 *   <li>Activation and resumption: validated against the reviewed template, company authority
 *       (principal and workload operation grants) and the reviewer's own current authority, then
 *       reviewed by risk (roles, MFA, separation of duties, quorum, typed confirmation) on a
 *       trusted impact preview. Published by compare-and-set on state, version and generation.
 *   <li>Changes: classified as narrowing or expansion. Narrowing is applied at once; expansion is
 *       reviewed and becomes publishable only after the review delay. Publication is
 *       compare-and-set on the base version and generation: of two conflicting amendments only the
 *       first wins.
 *   <li>Every version or lifecycle change invalidates unclaimed approvals and grants of the task in
 *       the same transaction; budgets, history and UNKNOWN holds are untouched.
 *   <li>Trusted workflows instantiate registered templates; they activate without a human only
 *       inside the template's pre-approved automation bounds.
 * </ul>
 *
 * Exact-action approvals ({@link dev.fuzegate.control.approval.ApprovalService}) are a separate
 * permission and record and cannot change a contract.
 */
public final class TaskAdministration {

  /**
   * Settings.
   *
   * @param expansionDelay review delay before an approved expansion may be published
   */
  public record Settings(Duration expansionDelay) {
    public Settings {
      if (expansionDelay.isNegative()) {
        throw new IllegalArgumentException("FG-CFG-CONTROL-DELAY: delay must not be negative");
      }
    }
  }

  /**
   * A draft's state.
   *
   * @param draftId draft id
   * @param status NEEDS_CLARIFICATION or PROMOTED
   * @param clarifications what is still needed
   * @param taskId the DRAFT task created from it, once complete
   */
  public record DraftResult(
      String draftId, String status, List<String> clarifications, Optional<String> taskId) {}

  /**
   * A review's outcome.
   *
   * @param status PENDING, ACTIVE, REJECTED, APPROVED (waiting for its delay), PUBLISHED or
   *     SUPERSEDED
   * @param approvals approvals recorded
   * @param required approvals required
   * @param invalidation what an applied change invalidated, if one was applied
   */
  public record ReviewResult(
      String status,
      int approvals,
      int required,
      Optional<AuthorityInvalidation.Report> invalidation) {}

  /**
   * A proposed change.
   *
   * @param changeId change request id
   * @param status PROPOSED, or PUBLISHED when a narrowing was applied at once
   * @param changeClass NARROWING or EXPANSION
   * @param impact trusted impact preview
   * @param invalidation what the applied narrowing invalidated
   */
  public record ChangeResult(
      String changeId,
      String status,
      String changeClass,
      TaskImpact impact,
      Optional<AuthorityInvalidation.Report> invalidation) {}

  /**
   * A trusted workflow caller, from a verified service token and the workflow registry.
   *
   * @param tenant tenant
   * @param workflowId workflow id
   */
  public record WorkflowCaller(TenantId tenant, String workflowId) {}

  private final Transactions tx;
  private final Settings settings;

  public TaskAdministration(Transactions tx, Settings settings) {
    this.tx = tx;
    this.settings = settings;
  }

  // ---------------------------------------------------------------------------------------------
  // Drafts
  // ---------------------------------------------------------------------------------------------

  /**
   * Records a draft. {@code modelGenerated} marks output of a model (or agent) that the human is
   * submitting; it is recorded as a model draft and gains no authority from the submitter.
   */
  public DraftResult draft(HumanPrincipal author, boolean modelGenerated, TaskDraftProposal draft) {
    TaskActor actor =
        modelGenerated
            ? new TaskActor(TaskActorType.MODEL, Optional.of(author.principal()))
            : new TaskActor(TaskActorType.AUTHORIZED_HUMAN, Optional.of(author.principal()));
    return tx.run(
        c ->
            createDraft(
                c,
                author.tenant(),
                author.principal(),
                author.principal(),
                actor,
                draft,
                Optional.empty()));
  }

  /**
   * A successor of a terminal (COMPLETED, EXPIRED or REVOKED) task, when more work is needed (Phase
   * 10). It is a new DRAFT task with no authority, which must be activated like any other; its
   * lineage names the predecessor as parent and keeps the root, so aggregate limits keyed by the
   * root lineage carry over and history is kept. The draft must be complete as submitted.
   */
  public DraftResult successor(
      HumanPrincipal author, String predecessorTaskId, TaskDraftProposal draft) {
    return tx.run(
        c -> {
          TaskRecords.Current predecessor =
              TaskRecords.current(c, author.tenant(), predecessorTaskId, true);
          if (!TaskLifecycle.TERMINAL.contains(predecessor.state())) {
            throw new ControlRejectedException(ApprovalRejection.CONFLICT);
          }
          TaskTemplate template =
              TaskRecords.template(c, author.tenant(), draft.template(), draft.templateVersion());
          if (!DraftAssessment.assess(draft, template).isEmpty()) {
            throw new ControlRejectedException(ApprovalRejection.CONFLICT);
          }
          return createDraft(
              c,
              author.tenant(),
              author.principal(),
              author.principal(),
              new TaskActor(TaskActorType.AUTHORIZED_HUMAN, Optional.of(author.principal())),
              draft,
              Optional.of(predecessor.contract()));
        });
  }

  /** A human replaces a draft's contents with clarified ones (a model never clarifies). */
  public DraftResult clarify(HumanPrincipal human, String draftId, TaskDraftProposal replacement) {
    return tx.run(
        c -> {
          Map<String, Object> row =
              Sql.row(
                      c,
                      "select * from fuzegate.task_drafts where draft_id = ? and tenant_id = ?"
                          + " for update",
                      draftId,
                      human.tenant().value())
                  .orElseThrow(() -> new ControlRejectedException(ApprovalRejection.NOT_FOUND));
          if (!"NEEDS_CLARIFICATION".equals(row.get("status"))) {
            throw new ControlRejectedException(ApprovalRejection.CONFLICT);
          }
          TaskTemplate template =
              TaskRecords.template(
                  c, human.tenant(), replacement.template(), replacement.templateVersion());
          List<Clarification> needed = DraftAssessment.assess(replacement, template);
          int revision = ((Number) row.get("revision")).intValue() + 1;
          Sql.update(
              c,
              "update fuzegate.task_drafts set canonical_body = ?, clarifications = ?,"
                  + " status = ?, revision = ?, clarified_by = ? where draft_id = ?",
              CanonicalJson.bytes(replacement.toJson()),
              textArray(c, needed),
              needed.isEmpty() ? "COMPLETE" : "NEEDS_CLARIFICATION",
              revision,
              human.principal().value(),
              draftId);
          if (!needed.isEmpty()) {
            return new DraftResult(draftId, "NEEDS_CLARIFICATION", names(needed), Optional.empty());
          }
          TaskActor author =
              new TaskActor(
                  TaskActorType.valueOf((String) row.get("author_type")),
                  Optional.of(new PrincipalId((String) row.get("author_id"))));
          return promote(
              c,
              draftId,
              human.tenant(),
              new PrincipalId((String) row.get("initiating_principal")),
              author,
              replacement,
              template,
              Optional.empty());
        });
  }

  private DraftResult createDraft(
      Connection c,
      TenantId tenant,
      PrincipalId initiating,
      PrincipalId authorId,
      TaskActor author,
      TaskDraftProposal draft,
      Optional<TaskContract> predecessor)
      throws SQLException {
    TaskTemplate template =
        TaskRecords.template(c, tenant, draft.template(), draft.templateVersion());
    List<Clarification> needed = DraftAssessment.assess(draft, template);
    String draftId = "draft-" + UUID.randomUUID();
    Sql.update(
        c,
        "insert into fuzegate.task_drafts (draft_id, tenant_id, author_type, author_id,"
            + " initiating_principal, canonical_body, clarifications, status, revision)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, 1)",
        draftId,
        tenant.value(),
        author.type().name(),
        authorId.value(),
        initiating.value(),
        CanonicalJson.bytes(draft.toJson()),
        textArray(c, needed),
        needed.isEmpty() ? "COMPLETE" : "NEEDS_CLARIFICATION");
    if (!needed.isEmpty()) {
      return new DraftResult(draftId, "NEEDS_CLARIFICATION", names(needed), Optional.empty());
    }
    return promote(c, draftId, tenant, initiating, author, draft, template, predecessor);
  }

  /** A complete draft becomes a DRAFT task (version 1). Still no authority. */
  private DraftResult promote(
      Connection c,
      String draftId,
      TenantId tenant,
      PrincipalId initiating,
      TaskActor author,
      TaskDraftProposal draft,
      TaskTemplate template,
      Optional<TaskContract> predecessor)
      throws SQLException {
    Instant now = Sql.now(c);
    TaskId taskId = new TaskId("task-" + UUID.randomUUID());
    TaskLineage lineage =
        predecessor
            .map(p -> new TaskLineage(Optional.of(p.taskId()), p.lineage().root()))
            .orElse(new TaskLineage(Optional.empty(), taskId));
    TaskContract contract =
        DraftAssessment.contract(draft, template, taskId, tenant, initiating, author, now, lineage);
    if (!TemplateBounds.violations(contract, template).isEmpty()) {
      throw new ControlRejectedException(ApprovalRejection.TEMPLATE_BOUNDS);
    }
    TaskRecords.insertVersion(c, contract);
    Sql.update(
        c,
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        taskId.value(),
        tenant.value(),
        lineage.root().value());
    TaskActor recorded = contract.provenance().createdBy();
    TaskRecords.event(
        c, contract, Optional.empty(), TaskLifecycleState.DRAFT, 0, recorded, "DRAFT_CREATED", now);
    Sql.update(
        c,
        "update fuzegate.task_drafts set status = 'PROMOTED', task_id = ? where draft_id = ?",
        taskId.value(),
        draftId);
    return new DraftResult(draftId, "PROMOTED", List.of(), Optional.of(taskId.value()));
  }

  // ---------------------------------------------------------------------------------------------
  // Activation and resumption
  // ---------------------------------------------------------------------------------------------

  /** The trusted impact preview of activating (DRAFT) or resuming (PAUSED) a task. */
  public TaskImpact impact(HumanPrincipal caller, String taskId) {
    return tx.run(
        c -> {
          TaskRecords.Current current = TaskRecords.current(c, caller.tenant(), taskId, false);
          return TaskImpact.of(
              Optional.empty(),
              current.contract(),
              current.generation(),
              Optional.empty(),
              activationRequirement(current));
        });
  }

  /**
   * One review of an activation (DRAFT) or resumption (PAUSED). With enough approvals the task
   * becomes ACTIVE at the next generation.
   */
  public ReviewResult reviewActivation(
      HumanPrincipal reviewer,
      String taskId,
      Digest impactDigest,
      Map<ConfirmationField, String> confirmation,
      ApprovalRules.Decision decision) {
    return tx.run(
        c -> {
          TaskRecords.Current current = TaskRecords.current(c, reviewer.tenant(), taskId, true);
          if (current.state() != TaskLifecycleState.DRAFT
              && current.state() != TaskLifecycleState.PAUSED) {
            throw new ControlRejectedException(ApprovalRejection.CONFLICT);
          }
          TaskContract contract = current.contract();
          TaskTemplate template = TaskRecords.templateOf(c, contract);
          Instant now = Sql.now(c);
          validate(c, contract, template, now);
          TaskReviewRequirement requirement = activationRequirement(current);
          TaskImpact impact =
              TaskImpact.of(
                  Optional.empty(), contract, current.generation(), Optional.empty(), requirement);
          if (!impact.digest().equals(impactDigest)) {
            throw new ControlRejectedException(ApprovalRejection.PREVIEW_CHANGED);
          }
          if (decision == ApprovalRules.Decision.APPROVE
              && !HumanDirectory.mayPerform(
                  c, reviewer.tenant(), reviewer.principal(), contract.allowedOperations())) {
            // A reviewer cannot hand out authority they do not hold themselves.
            throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
          }
          String subject =
              current.state() == TaskLifecycleState.DRAFT ? "ACTIVATION" : "RESUMPTION";
          List<ApprovalRules.Vote> prior =
              reviews(
                  c,
                  "select reviewer_id, decision from fuzegate.task_reviews where task_id = ?"
                      + " and subject = ? and contract_version = ? and base_generation = ?"
                      + " and change_id is null order by decided_at",
                  taskId,
                  subject,
                  contract.contractVersion(),
                  current.generation());
          Optional<Digest> confirmed =
              admit(
                  c,
                  reviewer,
                  requirement,
                  impact,
                  TaskRecords.author(c, contract),
                  prior,
                  decision,
                  confirmation,
                  HumanDirectory.Role.TASK_ACTIVATOR);
          insertReview(
              c,
              reviewer,
              contract,
              subject,
              Optional.empty(),
              current.generation(),
              impact.digest(),
              decision,
              confirmed);
          List<ApprovalRules.Vote> all = new ArrayList<>(prior);
          all.add(new ApprovalRules.Vote(reviewer.principal(), decision));
          ApprovalRules.Tally tally = ApprovalRules.tally(requirement.votes(), all);
          int approvals = approvals(all);
          int required = requirement.votes().approvalsRequired();
          return switch (tally) {
            case PENDING -> new ReviewResult("PENDING", approvals, required, Optional.empty());
            case DENIED -> new ReviewResult("REJECTED", approvals, required, Optional.empty());
            case APPROVED -> {
              TaskLifecycle.require(
                  Optional.of(current.state()),
                  TaskLifecycleState.ACTIVE,
                  TaskActorType.AUTHORIZED_HUMAN,
                  new TaskTransitionContext(true, true, false, false));
              casState(c, taskId, current, TaskLifecycleState.ACTIVE);
              TaskRecords.event(
                  c,
                  contract,
                  Optional.of(current.state()),
                  TaskLifecycleState.ACTIVE,
                  current.generation(),
                  TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, reviewer.principal().value()),
                  subject.equals("ACTIVATION") ? "ACTIVATED" : "RESUMED",
                  now);
              yield new ReviewResult("ACTIVE", approvals, required, Optional.empty());
            }
          };
        });
  }

  private static TaskReviewRequirement activationRequirement(TaskRecords.Current current) {
    return current.state() == TaskLifecycleState.PAUSED
        ? TaskReviewRequirement.resumption(current.contract())
        : TaskReviewRequirement.activation(current.contract());
  }

  /**
   * Narrowing lifecycle changes by an authorized human: pause, revoke or complete. Applied at once;
   * unclaimed approvals and grants of the task become void.
   */
  public AuthorityInvalidation.Report transition(
      HumanPrincipal caller, String taskId, TaskLifecycleState to, String reason) {
    if (to != TaskLifecycleState.PAUSED
        && to != TaskLifecycleState.REVOKED
        && to != TaskLifecycleState.COMPLETED) {
      throw new ControlRejectedException(ApprovalRejection.CONFLICT);
    }
    return tx.run(
        c -> {
          TaskRecords.Current current = TaskRecords.current(c, caller.tenant(), taskId, true);
          boolean initiator = current.contract().initiatingPrincipal().equals(caller.principal());
          if (!initiator
              && !HumanDirectory.holds(
                  c,
                  caller.tenant(),
                  caller.principal(),
                  HumanDirectory.Role.TASK_ACTIVATOR,
                  Optional.empty())
              && !HumanDirectory.holds(
                  c,
                  caller.tenant(),
                  caller.principal(),
                  HumanDirectory.Role.TASK_CHANGE_REVIEWER,
                  Optional.empty())) {
            throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
          }
          try {
            TaskLifecycle.require(
                Optional.of(current.state()),
                to,
                TaskActorType.AUTHORIZED_HUMAN,
                TaskTransitionContext.NONE);
          } catch (IllegalTransitionException e) {
            throw new ControlRejectedException(ApprovalRejection.CONFLICT);
          }
          casState(c, taskId, current, to);
          TaskRecords.event(
              c,
              current.contract(),
              Optional.of(current.state()),
              to,
              current.generation(),
              TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, caller.principal().value()),
              reason,
              Sql.now(c));
          return AuthorityInvalidation.invalidate(
              c, caller.tenant().value(), taskId, "TASK_" + to.name());
        });
  }

  /**
   * The trusted clock (SYSTEM_CLOCK): every ACTIVE or PAUSED task whose validity window has ended
   * by the database's time expires, and its unclaimed approvals and grants become void (Phase 10).
   * Expiry blocks new effects; it asserts nothing about outstanding ones, which stay held for
   * reconciliation. Returns how many tasks expired.
   */
  public int expireDue(int limit) {
    return tx.run(
        c -> {
          Instant now = Sql.now(c);
          int expired = 0;
          for (Map<String, Object> row :
              Sql.rows(
                  c,
                  "select t.task_id, t.tenant_id from fuzegate.tasks t"
                      + " join fuzegate.task_contract_versions v on v.task_id = t.task_id"
                      + " and v.contract_version = t.current_contract_version"
                      + " where t.lifecycle_state in ('ACTIVE', 'PAUSED')"
                      + " and (convert_from(v.canonical_body, 'UTF8')::jsonb -> 'validity'"
                      + " ->> 'expires_at')::timestamptz <= now()"
                      + " order by t.task_id limit ? for update of t skip locked",
                  limit)) {
            String taskId = (String) row.get("task_id");
            TenantId tenant = new TenantId((String) row.get("tenant_id"));
            TaskRecords.Current current = TaskRecords.current(c, tenant, taskId, true);
            if (now.isBefore(current.contract().validity().expiresAt())) {
              continue;
            }
            TaskLifecycle.require(
                Optional.of(current.state()),
                TaskLifecycleState.EXPIRED,
                TaskActorType.SYSTEM_CLOCK,
                new TaskTransitionContext(false, false, false, true));
            casState(c, taskId, current, TaskLifecycleState.EXPIRED);
            TaskRecords.event(
                c,
                current.contract(),
                Optional.of(current.state()),
                TaskLifecycleState.EXPIRED,
                current.generation(),
                TaskActor.systemClock(),
                "VALIDITY_ENDED",
                now);
            AuthorityInvalidation.invalidate(c, tenant.value(), taskId, "TASK_EXPIRED");
            expired++;
          }
          return expired;
        });
  }

  /**
   * Completion from structured trusted business evidence (Phase 10), by a registered trusted
   * workflow: never from an agent's statement that it is finished. Every completion condition must
   * be met by the authoritative side-effect ledger: REFUND_RECORDED_FOR_ORDER needs a CONFIRMED
   * refund effect of this task for that order. HUMAN_CONFIRMATION and reply conditions cannot be
   * met by evidence (a human completes those). Completion blocks new effects and voids unclaimed
   * authority; it does not claim that outstanding effects are settled.
   */
  public AuthorityInvalidation.Report completeFromEvidence(WorkflowCaller workflow, String taskId) {
    return tx.run(
        c -> {
          if (Sql.count(
                  c,
                  "select count(*) from fuzegate.trusted_workflows where tenant_id = ?"
                      + " and workflow_id = ? and status = 'ACTIVE'",
                  workflow.tenant().value(),
                  workflow.workflowId())
              == 0) {
            throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
          }
          TaskRecords.Current current = TaskRecords.current(c, workflow.tenant(), taskId, true);
          if (current.state() != TaskLifecycleState.ACTIVE
              && current.state() != TaskLifecycleState.PAUSED) {
            throw new ControlRejectedException(ApprovalRejection.CONFLICT);
          }
          List<String> refundedOrders = new ArrayList<>();
          for (Map<String, Object> row :
              Sql.rows(
                  c,
                  "select convert_from(o.order_body, 'UTF8')::jsonb -> 'action'"
                      + " -> 'operation_arguments' -> 'refund.create' ->> 'order_id' as order_id"
                      + " from fuzegate.dispatch_outbox o"
                      + " join fuzegate.side_effect_ledger l on l.action_id = o.action_id"
                      + " where o.task_id = ? and o.tenant_id = ? and l.status = 'CONFIRMED'"
                      + " and l.operation = 'refund.create'",
                  taskId,
                  workflow.tenant().value())) {
            refundedOrders.add((String) row.get("order_id"));
          }
          boolean met =
              !current.contract().completionConditions().isEmpty()
                  && current.contract().completionConditions().stream()
                      .allMatch(
                          condition ->
                              condition.type() == CompletionConditionType.REFUND_RECORDED_FOR_ORDER
                                  && condition.resource().isPresent()
                                  && refundedOrders.contains(
                                      condition.resource().get().id().value()));
          if (!met) {
            throw new ControlRejectedException(ApprovalRejection.CONFLICT);
          }
          TaskLifecycle.require(
              Optional.of(current.state()),
              TaskLifecycleState.COMPLETED,
              TaskActorType.TRUSTED_WORKFLOW,
              new TaskTransitionContext(false, false, true, false));
          casState(c, taskId, current, TaskLifecycleState.COMPLETED);
          TaskRecords.event(
              c,
              current.contract(),
              Optional.of(current.state()),
              TaskLifecycleState.COMPLETED,
              current.generation(),
              TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, workflow.workflowId()),
              "COMPLETION_EVIDENCE",
              Sql.now(c));
          return AuthorityInvalidation.invalidate(
              c, workflow.tenant().value(), taskId, "TASK_COMPLETED");
        });
  }

  // ---------------------------------------------------------------------------------------------
  // Changes
  // ---------------------------------------------------------------------------------------------

  /**
   * Proposes the next contract version. A narrowing proposed by a holder of the change-reviewer
   * role is applied at once; anything else waits for review.
   */
  public ChangeResult proposeChange(
      HumanPrincipal requester, String taskId, TaskContract proposed, String reason) {
    return tx.run(
        c -> {
          TaskRecords.Current current = TaskRecords.current(c, requester.tenant(), taskId, true);
          if (current.state() != TaskLifecycleState.ACTIVE
              && current.state() != TaskLifecycleState.PAUSED) {
            throw new ControlRejectedException(ApprovalRejection.CONFLICT);
          }
          boolean reviewer =
              HumanDirectory.holds(
                  c,
                  requester.tenant(),
                  requester.principal(),
                  HumanDirectory.Role.TASK_CHANGE_REVIEWER,
                  Optional.empty());
          if (!reviewer
              && !current.contract().initiatingPrincipal().equals(requester.principal())) {
            throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
          }
          Instant now = Sql.now(c);
          TaskChangeRequest request;
          ContractChange change;
          try {
            request =
                new TaskChangeRequest(
                    new ChangeRequestId("chg-" + UUID.randomUUID()),
                    requester.tenant(),
                    new TaskId(taskId),
                    current.contract().contractVersion(),
                    current.contract().contractDigest(),
                    current.generation(),
                    proposed,
                    TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, requester.principal().value()),
                    reason,
                    ChangeRequestStatus.PROPOSED,
                    now);
            change = ContractChange.classify(current.contract(), proposed);
          } catch (IllegalArgumentException e) {
            throw new ControlRejectedException(ApprovalRejection.BINDING_MISMATCH);
          }
          TaskTemplate template = TaskRecords.templateOf(c, proposed);
          validate(c, proposed, template, now);
          TaskReviewRequirement requirement =
              TaskReviewRequirement.change(change, proposed, settings.expansionDelay());
          TaskImpact impact =
              TaskImpact.of(
                  Optional.of(current.contract()),
                  proposed,
                  current.generation(),
                  Optional.of(change),
                  requirement);
          Sql.update(
              c,
              "insert into fuzegate.task_change_requests (change_id, tenant_id, task_id,"
                  + " base_contract_version, base_contract_digest, base_lifecycle_generation,"
                  + " proposed_contract_digest, requested_by_type, status, created_at,"
                  + " canonical_body, requested_by_id, change_class, impact_digest)"
                  + " values (?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?, ?, ?, ?, ?)",
              request.id().value(),
              requester.tenant().value(),
              taskId,
              request.baseContractVersion(),
              request.baseContractDigest().value(),
              request.baseLifecycleGeneration(),
              proposed.contractDigest().value(),
              TaskActorType.AUTHORIZED_HUMAN.name(),
              now,
              CanonicalJson.bytes(request.toJson()),
              requester.principal().value(),
              change.changeClass().name(),
              impact.digest().value());
          if (change.changeClass() == ContractChange.ChangeClass.NARROWING && reviewer) {
            insertReview(
                c,
                requester,
                current.contract(),
                "CHANGE",
                Optional.of(request.id().value()),
                current.generation(),
                impact.digest(),
                ApprovalRules.Decision.APPROVE,
                Optional.empty());
            approveChange(c, request.id().value(), Duration.ZERO);
            AuthorityInvalidation.Report report = publish(c, requester, request, change, current);
            return new ChangeResult(
                request.id().value(),
                "PUBLISHED",
                change.changeClass().name(),
                impact,
                Optional.of(report));
          }
          return new ChangeResult(
              request.id().value(),
              "PROPOSED",
              change.changeClass().name(),
              impact,
              Optional.empty());
        });
  }

  /** The trusted impact preview of a proposed change, recomputed from the stored records. */
  public TaskImpact changeImpact(HumanPrincipal caller, String changeId) {
    return tx.run(
        c -> {
          return impactOf(change(c, caller.tenant(), changeId, false));
        });
  }

  /**
   * One review of a proposed change. A stale change (its base is no longer current) is superseded;
   * an approved narrowing is published at once; an approved expansion becomes publishable after the
   * review delay.
   */
  public ReviewResult reviewChange(
      HumanPrincipal reviewer,
      String changeId,
      Digest impactDigest,
      Map<ConfirmationField, String> confirmation,
      ApprovalRules.Decision decision) {
    return tx.run(
        c -> {
          ChangeRecord record = change(c, reviewer.tenant(), changeId, false);
          TaskRecords.Current current =
              TaskRecords.current(c, reviewer.tenant(), record.taskId(), true);
          Map<String, Object> row = lockChange(c, changeId);
          if (!"PROPOSED".equals(row.get("status"))) {
            throw new ControlRejectedException(ApprovalRejection.APPROVAL_CLOSED);
          }
          if (!baseIsCurrent(record, current)) {
            supersede(c, changeId);
            return new ReviewResult("SUPERSEDED", 0, 0, Optional.empty());
          }
          TaskImpact impact = impactOf(record);
          if (!impact.digest().equals(impactDigest)
              || !impact.digest().value().equals(row.get("impact_digest"))) {
            throw new ControlRejectedException(ApprovalRejection.PREVIEW_CHANGED);
          }
          TaskContract proposed = record.request().proposedContract();
          if (decision == ApprovalRules.Decision.APPROVE) {
            validate(c, proposed, TaskRecords.templateOf(c, proposed), Sql.now(c));
            if (!HumanDirectory.mayPerform(
                c, reviewer.tenant(), reviewer.principal(), proposed.allowedOperations())) {
              throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
            }
          }
          TaskReviewRequirement requirement = requirement(record);
          List<ApprovalRules.Vote> prior =
              reviews(
                  c,
                  "select reviewer_id, decision from fuzegate.task_reviews where change_id = ?"
                      + " order by decided_at",
                  changeId);
          Optional<Digest> confirmed =
              admit(
                  c,
                  reviewer,
                  requirement,
                  impact,
                  Optional.of(new PrincipalId((String) row.get("requested_by_id"))),
                  prior,
                  decision,
                  confirmation,
                  HumanDirectory.Role.TASK_CHANGE_REVIEWER);
          insertReview(
              c,
              reviewer,
              current.contract(),
              "CHANGE",
              Optional.of(changeId),
              current.generation(),
              impact.digest(),
              decision,
              confirmed);
          List<ApprovalRules.Vote> all = new ArrayList<>(prior);
          all.add(new ApprovalRules.Vote(reviewer.principal(), decision));
          ApprovalRules.Tally tally = ApprovalRules.tally(requirement.votes(), all);
          int approvals = approvals(all);
          int required = requirement.votes().approvalsRequired();
          return switch (tally) {
            case PENDING -> new ReviewResult("PENDING", approvals, required, Optional.empty());
            case DENIED -> {
              Sql.update(
                  c,
                  "update fuzegate.task_change_requests set status = 'REJECTED'"
                      + " where change_id = ?",
                  changeId);
              yield new ReviewResult("REJECTED", approvals, required, Optional.empty());
            }
            case APPROVED -> {
              approveChange(c, changeId, requirement.delay());
              if (requirement.delay().isZero()) {
                AuthorityInvalidation.Report report =
                    publish(c, reviewer, record.request(), record.change(), current);
                yield new ReviewResult("PUBLISHED", approvals, required, Optional.of(report));
              }
              yield new ReviewResult("APPROVED", approvals, required, Optional.empty());
            }
          };
        });
  }

  /** Publishes an approved change whose review delay has passed. */
  public ReviewResult publish(HumanPrincipal caller, String changeId) {
    return tx.run(
        c -> {
          ChangeRecord record = change(c, caller.tenant(), changeId, false);
          TaskRecords.Current current =
              TaskRecords.current(c, caller.tenant(), record.taskId(), true);
          Map<String, Object> row = lockChange(c, changeId);
          if (!"APPROVED".equals(row.get("status")) || row.get("published_at") != null) {
            throw new ControlRejectedException(ApprovalRejection.APPROVAL_CLOSED);
          }
          if (!HumanDirectory.holds(
                  c,
                  caller.tenant(),
                  caller.principal(),
                  HumanDirectory.Role.TASK_CHANGE_REVIEWER,
                  Optional.empty())
              && !caller.principal().value().equals(row.get("requested_by_id"))) {
            throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
          }
          if (!baseIsCurrent(record, current)) {
            supersede(c, changeId);
            return new ReviewResult("SUPERSEDED", 0, 0, Optional.empty());
          }
          if (Sql.bool(c, "select now() < ? as early", row.get("effective_at"))) {
            throw new ControlRejectedException(ApprovalRejection.NOT_YET_EFFECTIVE);
          }
          AuthorityInvalidation.Report report =
              publish(c, caller, record.request(), record.change(), current);
          return new ReviewResult("PUBLISHED", 0, 0, Optional.of(report));
        });
  }

  private AuthorityInvalidation.Report publish(
      Connection c,
      HumanPrincipal actor,
      TaskChangeRequest request,
      ContractChange change,
      TaskRecords.Current current)
      throws SQLException {
    TaskContract proposed = request.proposedContract();
    TaskRecords.insertVersion(c, proposed);
    Sql.update(
        c,
        "update fuzegate.task_change_requests set published_at = now() where change_id = ?",
        request.id().value());
    // Compare-and-set on the base version and generation (TINV-06).
    int updated =
        Sql.update(
            c,
            "update fuzegate.tasks set current_contract_version = ?, lifecycle_generation = ?,"
                + " updated_at = now() where task_id = ? and current_contract_version = ?"
                + " and lifecycle_generation = ? and lifecycle_state in ('ACTIVE', 'PAUSED')",
            proposed.contractVersion(),
            current.generation() + 1,
            request.task().value(),
            current.contract().contractVersion(),
            current.generation());
    if (updated != 1) {
      throw new ControlRejectedException(ApprovalRejection.CONFLICT);
    }
    Sql.update(
        c,
        "update fuzegate.task_change_requests set status = 'SUPERSEDED' where task_id = ?"
            + " and change_id <> ? and status in ('PROPOSED', 'APPROVED')"
            + " and published_at is null",
        request.task().value(),
        request.id().value());
    AuthorityInvalidation.Report report =
        AuthorityInvalidation.invalidate(
            c, request.tenant().value(), request.task().value(), "TASK_VERSION_CHANGED");
    Sql.update(
        c,
        "insert into fuzegate.task_version_publications (task_id, tenant_id, contract_version,"
            + " contract_digest, change_id, change_class, from_generation, to_generation,"
            + " published_by_type, published_by_id, invalidated_approvals, revoked_grants,"
            + " claimed_attempts, unknown_reservations)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, 'AUTHORIZED_HUMAN', ?, ?, ?, ?, ?)",
        request.task().value(),
        request.tenant().value(),
        proposed.contractVersion(),
        proposed.contractDigest().value(),
        request.id().value(),
        change.changeClass().name(),
        current.generation(),
        current.generation() + 1,
        actor.principal().value(),
        report.invalidatedApprovals(),
        report.revokedGrants(),
        report.claimedAttempts(),
        report.unknownReservations());
    return report;
  }

  // ---------------------------------------------------------------------------------------------
  // Trusted workflows
  // ---------------------------------------------------------------------------------------------

  /**
   * A result of workflow instantiation.
   *
   * @param draft the draft (and DRAFT task, when complete) as created by the original request
   * @param activated whether THIS call activated the task (always false for a replay)
   * @param replayed whether this call returned an earlier instantiation for the same key
   * @param activatedAtCreation whether the original instantiation activated the task (historical)
   * @param currentLifecycleState the task's lifecycle state now, read in this transaction
   */
  public record WorkflowResult(
      DraftResult draft,
      boolean activated,
      boolean replayed,
      boolean activatedAtCreation,
      Optional<TaskLifecycleState> currentLifecycleState) {}

  /** Domain of the request digest that binds an idempotency key to one creation request. */
  static final String INSTANTIATION_DIGEST_DOMAIN = "fuzegate.workflow-instantiation.v1";

  /**
   * The digest binding a key to the complete validated creation request: the initiating principal
   * and the canonical draft (template, version, operations, scope, ceilings and every parameter).
   * Tenant and workflow are part of the key's scope, taken from the verified workflow token.
   */
  static String instantiationDigest(PrincipalId initiating, TaskDraftProposal draft) {
    byte[] canonical =
        CanonicalJson.bytes(
            dev.fuzegate.contracts.json.JsonObject.builder()
                .put("initiating_principal", initiating.value())
                .put("draft", draft.toJson())
                .build());
    try {
      java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
      sha.update(INSTANTIATION_DIGEST_DOMAIN.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
      sha.update((byte) 0);
      return "sha256:" + java.util.HexFormat.of().formatHex(sha.digest(canonical));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  /**
   * Instantiates a registered template for a trusted workflow, idempotently per (tenant, workflow,
   * key) (D-G3-09). Inside the template's automation bounds the workflow activates the task itself;
   * outside them the task stays DRAFT for an authorized human. A workflow can never activate
   * anything outside the template.
   *
   * <p>The workflow's current authorization is checked first on every call, including retries.
   * Calls with the same key are serialized by a transaction-scoped advisory lock (the primary key
   * is the backstop). A retry with the same request returns the original result and the task's
   * current state and writes nothing: it never reactivates, re-reviews or re-creates anything. The
   * same key with a different request is refused. The idempotency record commits with the draft,
   * task, review and lifecycle event, or not at all.
   */
  public WorkflowResult instantiate(
      WorkflowCaller workflow,
      String idempotencyKey,
      PrincipalId initiating,
      TaskDraftProposal draft) {
    String digest = instantiationDigest(initiating, draft);
    return tx.run(
        c -> {
          if (Sql.count(
                  c,
                  "select count(*) from fuzegate.trusted_workflows where tenant_id = ?"
                      + " and workflow_id = ? and template_id = ? and template_version = ?"
                      + " and status = 'ACTIVE'",
                  workflow.tenant().value(),
                  workflow.workflowId(),
                  draft.template().value(),
                  draft.templateVersion())
              == 0) {
            throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
          }
          Sql.rows(
              c,
              "select 1 from (select pg_advisory_xact_lock(hashtextextended(?, 0))) l",
              "workflow-instantiation/"
                  + workflow.tenant().value()
                  + "/"
                  + workflow.workflowId()
                  + "/"
                  + idempotencyKey);
          Optional<Map<String, Object>> earlier =
              Sql.row(
                  c,
                  "select request_digest, draft_id, draft_status, task_id, activated_at_creation"
                      + " from fuzegate.workflow_instantiations where tenant_id = ?"
                      + " and workflow_id = ? and idempotency_key = ?",
                  workflow.tenant().value(),
                  workflow.workflowId(),
                  idempotencyKey);
          if (earlier.isPresent()) {
            return replay(c, workflow, earlier.get(), digest);
          }
          WorkflowResult created = createForWorkflow(c, workflow, initiating, draft);
          Sql.update(
              c,
              "insert into fuzegate.workflow_instantiations (tenant_id, workflow_id,"
                  + " idempotency_key, request_digest, draft_id, draft_status, task_id,"
                  + " activated_at_creation) values (?, ?, ?, ?, ?, ?, ?, ?)",
              workflow.tenant().value(),
              workflow.workflowId(),
              idempotencyKey,
              digest,
              created.draft().draftId(),
              created.draft().status(),
              created.draft().taskId().orElse(null),
              created.activated());
          return created;
        });
  }

  /** The original result for a repeated key, with the task's current state; writes nothing. */
  private WorkflowResult replay(
      Connection c, WorkflowCaller workflow, Map<String, Object> earlier, String digest)
      throws SQLException {
    if (!digest.equals(earlier.get("request_digest"))) {
      throw new ControlRejectedException(ApprovalRejection.IDEMPOTENCY_KEY_REUSED);
    }
    String draftId = (String) earlier.get("draft_id");
    Optional<String> taskId = Optional.ofNullable((String) earlier.get("task_id"));
    List<String> clarifications = new ArrayList<>();
    for (Map<String, Object> r :
        Sql.rows(
            c,
            "select x.name from fuzegate.task_drafts d,"
                + " unnest(d.clarifications) with ordinality as x(name, n)"
                + " where d.draft_id = ? and d.tenant_id = ? order by x.n",
            draftId,
            workflow.tenant().value())) {
      clarifications.add((String) r.get("name"));
    }
    Optional<TaskLifecycleState> current = Optional.empty();
    if (taskId.isPresent()) {
      current =
          Sql.row(
                  c,
                  "select lifecycle_state from fuzegate.tasks where task_id = ? and tenant_id = ?",
                  taskId.get(),
                  workflow.tenant().value())
              .map(r -> TaskLifecycleState.valueOf((String) r.get("lifecycle_state")));
    }
    return new WorkflowResult(
        new DraftResult(draftId, (String) earlier.get("draft_status"), clarifications, taskId),
        false,
        true,
        Boolean.TRUE.equals(earlier.get("activated_at_creation")),
        current);
  }

  /** The unchanged creation path of a first instantiation (inside the caller's transaction). */
  private WorkflowResult createForWorkflow(
      Connection c, WorkflowCaller workflow, PrincipalId initiating, TaskDraftProposal draft)
      throws SQLException {
    DraftResult result =
        createDraft(
            c,
            workflow.tenant(),
            initiating,
            new PrincipalId(workflow.workflowId()),
            TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, workflow.workflowId()),
            draft,
            Optional.empty());
    if (result.taskId().isEmpty()) {
      return new WorkflowResult(result, false, false, false, Optional.empty());
    }
    TaskRecords.Current current =
        TaskRecords.current(c, workflow.tenant(), result.taskId().get(), true);
    TaskContract contract = current.contract();
    TaskTemplate template = TaskRecords.templateOf(c, contract);
    Instant now = Sql.now(c);
    validate(c, contract, template, now);
    if (!TemplateBounds.withinAutomation(contract, template)) {
      return new WorkflowResult(result, false, false, false, Optional.of(TaskLifecycleState.DRAFT));
    }
    TaskImpact impact =
        TaskImpact.of(
            Optional.empty(),
            contract,
            current.generation(),
            Optional.empty(),
            TaskReviewRequirement.activation(contract));
    Sql.update(
        c,
        "insert into fuzegate.task_reviews (review_id, tenant_id, task_id, subject,"
            + " contract_version, contract_digest, base_generation, impact_digest,"
            + " reviewer_type, reviewer_id, decision, mfa_assurance)"
            + " values (?, ?, ?, 'ACTIVATION', ?, ?, ?, ?, 'TRUSTED_WORKFLOW', ?,"
            + " 'APPROVE', 'NONE')",
        "rev-" + UUID.randomUUID(),
        workflow.tenant().value(),
        contract.taskId().value(),
        contract.contractVersion(),
        contract.contractDigest().value(),
        current.generation(),
        impact.digest().value(),
        workflow.workflowId());
    TaskLifecycle.require(
        Optional.of(TaskLifecycleState.DRAFT),
        TaskLifecycleState.ACTIVE,
        TaskActorType.TRUSTED_WORKFLOW,
        new TaskTransitionContext(true, true, false, false));
    casState(c, contract.taskId().value(), current, TaskLifecycleState.ACTIVE);
    TaskRecords.event(
        c,
        contract,
        Optional.of(TaskLifecycleState.DRAFT),
        TaskLifecycleState.ACTIVE,
        current.generation(),
        TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, workflow.workflowId()),
        "ACTIVATED_WITHIN_TEMPLATE",
        now);
    return new WorkflowResult(result, true, false, true, Optional.of(TaskLifecycleState.ACTIVE));
  }

  // ---------------------------------------------------------------------------------------------
  // Shared checks
  // ---------------------------------------------------------------------------------------------

  /**
   * Validates a contract against its template, company authority and time (fresh on every
   * activation, resumption and change review).
   */
  private static void validate(
      Connection c, TaskContract contract, TaskTemplate template, Instant now) throws SQLException {
    if (!TemplateBounds.violations(contract, template).isEmpty()) {
      throw new ControlRejectedException(ApprovalRejection.TEMPLATE_BOUNDS);
    }
    if (!now.isBefore(contract.validity().expiresAt())) {
      throw new ControlRejectedException(ApprovalRejection.TASK_STALE);
    }
    // Company authority: the initiating principal and every authorized workload must hold the
    // operations the contract allows. A contract never grants more than the registry does.
    if (!HumanDirectory.mayPerform(
        c, contract.tenant(), contract.initiatingPrincipal(), contract.allowedOperations())) {
      throw new ControlRejectedException(ApprovalRejection.POLICY_REFUSED);
    }
    for (WorkloadBinding binding : contract.workloads()) {
      if (!workloadMayPerform(
          c, contract.tenant(), binding.workload(), contract.allowedOperations())) {
        throw new ControlRejectedException(ApprovalRejection.POLICY_REFUSED);
      }
    }
  }

  private static boolean workloadMayPerform(
      Connection c, TenantId tenant, WorkloadId workload, List<Operation> operations)
      throws SQLException {
    if (Sql.count(
            c,
            "select count(*) from fuzegate.workloads where tenant_id = ? and workload_id = ?"
                + " and status = 'ACTIVE'",
            tenant.value(),
            workload.value())
        == 0) {
      return false;
    }
    for (Operation op : operations) {
      if (Sql.count(
              c,
              "select count(*) from fuzegate.workload_operation_grants where tenant_id = ?"
                  + " and workload_id = ? and operation = ?",
              tenant.value(),
              workload.value(),
              op.wire())
          == 0) {
        return false;
      }
    }
    return true;
  }

  /** Vote admission for task reviews; returns the confirmation digest for an approval. */
  private static Optional<Digest> admit(
      Connection c,
      HumanPrincipal reviewer,
      TaskReviewRequirement requirement,
      TaskImpact impact,
      Optional<PrincipalId> author,
      List<ApprovalRules.Vote> prior,
      ApprovalRules.Decision decision,
      Map<ConfirmationField, String> confirmation,
      HumanDirectory.Role role)
      throws SQLException {
    boolean holds =
        HumanDirectory.holds(c, reviewer.tenant(), reviewer.principal(), role, Optional.empty());
    // With no human author (a workflow's draft), nobody is excluded as the author.
    PrincipalId excluded = author.orElse(new PrincipalId("no-author-" + UUID.randomUUID()));
    Optional<ApprovalRejection> refused =
        ApprovalRules.admissible(
            requirement.votes(),
            excluded,
            new ApprovalRules.Approver(
                reviewer.principal(), holds, reviewer.auth().mfa().present()),
            prior,
            decision);
    if (refused.isPresent()) {
      throw new ControlRejectedException(refused.get());
    }
    if (decision == ApprovalRules.Decision.DENY
        || requirement.votes().typedConfirmation().isEmpty()) {
      return Optional.empty();
    }
    Optional<ApprovalRejection> typed =
        TypedConfirmation.check(
            requirement.votes().typedConfirmation(), impact.confirmationValues(), confirmation);
    if (typed.isPresent()) {
      throw new ControlRejectedException(typed.get());
    }
    return Optional.of(TypedConfirmation.digest(impact.digest(), confirmation));
  }

  private static void insertReview(
      Connection c,
      HumanPrincipal reviewer,
      TaskContract contract,
      String subject,
      Optional<String> changeId,
      long baseGeneration,
      Digest impactDigest,
      ApprovalRules.Decision decision,
      Optional<Digest> confirmation)
      throws SQLException {
    Sql.update(
        c,
        "insert into fuzegate.task_reviews (review_id, tenant_id, task_id, subject, change_id,"
            + " contract_version, contract_digest, base_generation, impact_digest, reviewer_type,"
            + " reviewer_id, decision, idp_issuer, idp_subject, auth_time, mfa_assurance,"
            + " confirmation_digest) values (?, ?, ?, ?, ?, ?, ?, ?, ?, 'AUTHORIZED_HUMAN', ?, ?,"
            + " ?, ?, ?, ?, ?)",
        "rev-" + UUID.randomUUID(),
        reviewer.tenant().value(),
        contract.taskId().value(),
        subject,
        changeId.orElse(null),
        contract.contractVersion(),
        contract.contractDigest().value(),
        baseGeneration,
        impactDigest.value(),
        reviewer.principal().value(),
        decision == ApprovalRules.Decision.APPROVE ? "APPROVE" : "REJECT",
        reviewer.auth().issuer(),
        reviewer.auth().subject(),
        reviewer.auth().authTime(),
        reviewer.auth().mfa().name(),
        confirmation.map(Digest::value).orElse(null));
  }

  private static List<ApprovalRules.Vote> reviews(Connection c, String sql, Object... args)
      throws SQLException {
    List<ApprovalRules.Vote> out = new ArrayList<>();
    for (Map<String, Object> row : Sql.rows(c, sql, args)) {
      out.add(
          new ApprovalRules.Vote(
              new PrincipalId((String) row.get("reviewer_id")),
              "APPROVE".equals(row.get("decision"))
                  ? ApprovalRules.Decision.APPROVE
                  : ApprovalRules.Decision.DENY));
    }
    return out;
  }

  private static int approvals(List<ApprovalRules.Vote> votes) {
    return (int)
        votes.stream()
            .filter(v -> v.decision() == ApprovalRules.Decision.APPROVE)
            .map(ApprovalRules.Vote::approver)
            .distinct()
            .count();
  }

  /** Compare-and-set of the lifecycle state on the observed state, version and generation. */
  private static void casState(
      Connection c, String taskId, TaskRecords.Current current, TaskLifecycleState to)
      throws SQLException {
    int updated =
        Sql.update(
            c,
            "update fuzegate.tasks set lifecycle_state = ?, lifecycle_generation = ?,"
                + " updated_at = now() where task_id = ? and lifecycle_state = ?"
                + " and lifecycle_generation = ? and current_contract_version = ?",
            to.name(),
            current.generation() + 1,
            taskId,
            current.state().name(),
            current.generation(),
            current.contract().contractVersion());
    if (updated != 1) {
      throw new ControlRejectedException(ApprovalRejection.CONFLICT);
    }
  }

  /**
   * A stored change request with the base version it amends.
   *
   * @param taskId task
   * @param request the request as proposed
   * @param base the contract version it amends
   * @param change its classification against that base
   */
  private record ChangeRecord(
      String taskId, TaskChangeRequest request, TaskContract base, ContractChange change) {}

  private static ChangeRecord change(Connection c, TenantId tenant, String changeId, boolean lock)
      throws SQLException {
    Map<String, Object> row =
        Sql.row(
                c,
                "select task_id, canonical_body from fuzegate.task_change_requests"
                    + " where change_id = ? and tenant_id = ?"
                    + (lock ? " for update" : ""),
                changeId,
                tenant.value())
            .orElseThrow(() -> new ControlRejectedException(ApprovalRejection.NOT_FOUND));
    TaskChangeRequest request =
        Contracts.parseTrusted(
            (byte[]) row.get("canonical_body"),
            TaskChangeRequest.SCHEMA,
            TaskChangeRequest::fromFields);
    TaskContract base =
        TaskRecords.contract(
            Sql.row(
                    c,
                    "select contract_digest, canonical_body from fuzegate.task_contract_versions"
                        + " where task_id = ? and contract_version = ? and tenant_id = ?",
                    request.task().value(),
                    request.baseContractVersion(),
                    tenant.value())
                .orElseThrow(() -> new IllegalStateException("base version missing")));
    return new ChangeRecord(
        (String) row.get("task_id"),
        request,
        base,
        ContractChange.classify(base, request.proposedContract()));
  }

  private static Map<String, Object> lockChange(Connection c, String changeId) throws SQLException {
    return Sql.row(
            c,
            "select * from fuzegate.task_change_requests where change_id = ? for update",
            changeId)
        .orElseThrow(() -> new ControlRejectedException(ApprovalRejection.NOT_FOUND));
  }

  private static boolean baseIsCurrent(ChangeRecord record, TaskRecords.Current current) {
    return current.contract().contractVersion() == record.request().baseContractVersion()
        && current.contract().contractDigest().equals(record.request().baseContractDigest())
        && current.generation() == record.request().baseLifecycleGeneration()
        && (current.state() == TaskLifecycleState.ACTIVE
            || current.state() == TaskLifecycleState.PAUSED);
  }

  private static void supersede(Connection c, String changeId) throws SQLException {
    Sql.update(
        c,
        "update fuzegate.task_change_requests set status = 'SUPERSEDED' where change_id = ?",
        changeId);
  }

  private void approveChange(Connection c, String changeId, Duration delay) throws SQLException {
    Sql.update(
        c,
        "update fuzegate.task_change_requests set status = 'APPROVED', approved_at = now(),"
            + " effective_at = now() + make_interval(secs => ?) where change_id = ?",
        (double) delay.toSeconds(),
        changeId);
  }

  private TaskReviewRequirement requirement(ChangeRecord record) {
    return TaskReviewRequirement.change(
        record.change(), record.request().proposedContract(), settings.expansionDelay());
  }

  private TaskImpact impactOf(ChangeRecord record) {
    return TaskImpact.of(
        Optional.of(record.base()),
        record.request().proposedContract(),
        record.request().baseLifecycleGeneration(),
        Optional.of(record.change()),
        requirement(record));
  }

  private static Array textArray(Connection c, List<Clarification> values) throws SQLException {
    return c.createArrayOf("text", names(values).toArray());
  }

  private static List<String> names(List<Clarification> values) {
    return values.stream().map(Clarification::name).toList();
  }
}
