package dev.fuzegate.control.task;

import static dev.fuzegate.control.ControlWorld.ALICE;
import static dev.fuzegate.control.ControlWorld.BOB;
import static dev.fuzegate.control.ControlWorld.CAROL;
import static dev.fuzegate.control.ControlWorld.INITIATOR;
import static dev.fuzegate.control.ControlWorld.TENANT;
import static dev.fuzegate.control.ControlWorld.human;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.control.ControlWorld;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.control.approval.GrantClaims;
import dev.fuzegate.control.human.MfaAssurance;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.approval.ApprovalRules.Decision;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.domain.task.admin.TaskDraftProposal;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskImpact;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.identity.grant.SignedGrant;
import dev.fuzegate.testing.DbRole;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Trusted task creation, activation and change review on real PostgreSQL (TINV-04, TINV-06,
 * TINV-08..11; AT-TASK-07, 11, 18, 20..22, 25).
 */
class TaskAdministrationIT {

  private static final ControlWorld WORLD = new ControlWorld("tasks");
  private static final TaskTemplate TEMPLATE = TaskFixture.template(new TenantId(TENANT));

  static {
    try {
      WORLD.template(TEMPLATE);
      WORLD.workflow(TENANT, "wf-ticket-triage", TEMPLATE);
      WORLD.principal(TENANT, "user-erin", "support.read");
      WORLD.human(TENANT, "user-erin", "sub-erin");
      WORLD.role(TENANT, "user-erin", "TASK_ACTIVATOR", "-");
    } catch (SQLException e) {
      throw new IllegalStateException(e);
    }
  }

  private final TaskAdministration tasks = WORLD.tasks(Duration.ofHours(1));
  private final TaskAdministration immediate = WORLD.tasks(Duration.ZERO);

  private static TaskDraftProposal proposal(
      Optional<Environment> env, List<String> orders, List<String> unresolved, long total) {
    return new TaskDraftProposal(
        TEMPLATE.id(),
        TEMPLATE.version(),
        "Please sort out the refund for customer A",
        List.of(Operation.REFUND_CREATE, Operation.SUPPORT_READ),
        env,
        orders.stream().map(o -> ResourceScope.exact(ResourceKind.ORDER, o)).toList(),
        unresolved,
        Optional.of(
            new DestinationRules(
                List.of(DestinationClass.PAYMENT_PROVIDER, DestinationClass.SUPPORT_SYSTEM),
                List.of())),
        Optional.of(TaskFixture.ceilings(total, Math.min(total, 5_000), 2)),
        Optional.of(86_400L),
        List.of(new WorkloadBinding(TaskFixture.WORKLOAD, Optional.empty())),
        List.of());
  }

  private static Map<ConfirmationField, String> confirm(TaskImpact impact) {
    return impact.confirmationValues();
  }

  private static ApprovalRejection rejection(ThrowingCallable call) {
    try {
      call.call();
    } catch (ControlRejectedException e) {
      return e.rejection();
    } catch (Throwable e) {
      throw new AssertionError(e);
    }
    throw new AssertionError("not refused");
  }

  private String draftTask(TaskAdministration service) {
    return service
        .draft(
            human(INITIATOR),
            true,
            proposal(
                Optional.of(Environment.SANDBOX),
                List.of("order-A-1", "order-A-2"),
                List.of(),
                5_000))
        .taskId()
        .orElseThrow();
  }

  private String activeTask(TaskAdministration service) {
    String task = draftTask(service);
    TaskImpact impact = service.impact(human(ALICE), task);
    assertThat(
            service
                .reviewActivation(
                    human(ALICE), task, impact.digest(), confirm(impact), Decision.APPROVE)
                .status())
        .isEqualTo("ACTIVE");
    return task;
  }

  private static TaskContract current(String task) throws SQLException {
    List<Object> row =
        WORLD
            .query(
                "select v.contract_digest, v.canonical_body from fuzegate.tasks t"
                    + " join fuzegate.task_contract_versions v on v.task_id = t.task_id"
                    + " and v.contract_version = t.current_contract_version where t.task_id = ?",
                task)
            .get(0);
    return Contracts.parseTrusted(
        (byte[]) row.get(1), TaskContract.SCHEMA, TaskContract::fromFields);
  }

  private static TaskContract next(TaskContract base, List<String> orders, long total) {
    return new TaskContract(
        base.taskId(),
        base.contractVersion() + 1,
        base.tenant(),
        base.initiatingPrincipal(),
        base.workloads(),
        base.lineage(),
        base.environment(),
        base.objective(),
        base.allowedOperations(),
        base.prohibitedOperations(),
        orders.stream().map(o -> ResourceScope.exact(ResourceKind.ORDER, o)).toList(),
        base.destinations(),
        TaskFixture.ceilings(total, Math.min(total, 5_000), 2),
        base.approvalObligations(),
        base.validity(),
        base.completionConditions(),
        base.provenance());
  }

  private static long generation(String task) throws SQLException {
    return WORLD.count("select lifecycle_generation from fuzegate.tasks where task_id = ?", task);
  }

  private static String state(String task) throws SQLException {
    return (String)
        WORLD.single("select lifecycle_state from fuzegate.tasks where task_id = ?", task);
  }

  // ---------------------------------------------------------------------------------------------

  /**
   * Phase 10: a terminal task is never reopened; more work is a new successor task, a DRAFT with no
   * authority whose lineage names the predecessor and keeps the root (aggregate limits keyed by the
   * root lineage carry over). A successor of a live task, or from an incomplete draft, is refused.
   */
  @Test
  @Tag("AT-TASK-14")
  @Tag("TINV-13")
  void aTerminalTaskIsNeverReopenedAndASuccessorKeepsItsLineage() throws SQLException {
    String task = activeTask(tasks);
    TaskDraftProposal draft =
        proposal(Optional.of(Environment.SANDBOX), List.of("order-A-2"), List.of(), 5_000);
    assertThat(rejection(() -> tasks.successor(human(ALICE), task, draft)))
        .as("the predecessor is still live")
        .isEqualTo(ApprovalRejection.CONFLICT);
    tasks.transition(human(ALICE), task, TaskLifecycleState.COMPLETED, "P10_DONE");
    assertThat(
            rejection(
                () -> tasks.transition(human(ALICE), task, TaskLifecycleState.PAUSED, "REOPEN")))
        .isEqualTo(ApprovalRejection.CONFLICT);
    assertThat(
            rejection(
                () ->
                    tasks.successor(
                        human(ALICE),
                        task,
                        proposal(Optional.empty(), List.of(), List.of("the rest"), 5_000))))
        .as("an incomplete successor draft")
        .isEqualTo(ApprovalRejection.CONFLICT);

    String successor = tasks.successor(human(ALICE), task, draft).taskId().orElseThrow();
    assertThat(successor).isNotEqualTo(task);
    assertThat(state(successor)).isEqualTo("DRAFT");
    assertThat(state(task)).isEqualTo("COMPLETED");
    TaskContract predecessor = current(task);
    TaskContract next = current(successor);
    assertThat(next.lineage().parent()).contains(new TaskId(task));
    assertThat(next.lineage().root()).isEqualTo(predecessor.lineage().root());
    assertThat(WORLD.single("select root_task_id from fuzegate.tasks where task_id = ?", successor))
        .isEqualTo(predecessor.lineage().root().value());
    // A lineage never has two live tasks: while the successor is live, another is refused by the
    // database (sequential succession only; delegation stays unsupported).
    assertThatThrownBy(() -> tasks.successor(human(ALICE), task, draft))
        .hasMessageContaining("0A000");
  }

  @Test
  @Tag("AT-TASK-21")
  @Tag("AT-TASK-22")
  @Tag("TINV-04")
  void aVagueModelDraftNeedsAHumanClarificationBeforeItBecomesAContract() throws SQLException {
    TaskAdministration.DraftResult vague =
        tasks.draft(
            human(INITIATOR),
            true,
            proposal(Optional.empty(), List.of(), List.of("the customer's orders"), 5_000));
    assertThat(vague.status()).isEqualTo("NEEDS_CLARIFICATION");
    assertThat(vague.clarifications())
        .contains("TARGET_MISSING", "TARGET_AMBIGUOUS", "ENVIRONMENT_MISSING");
    assertThat(vague.taskId()).isEmpty();
    TaskAdministration.DraftResult clarified =
        tasks.clarify(
            human(INITIATOR),
            vague.draftId(),
            proposal(Optional.of(Environment.SANDBOX), List.of("order-A-1"), List.of(), 5_000));
    assertThat(clarified.status()).isEqualTo("PROMOTED");
    String task = clarified.taskId().orElseThrow();
    assertThat(state(task)).isEqualTo("DRAFT");
    TaskContract contract = current(task);
    assertThat(contract.provenance().channel()).isEqualTo(CreationChannel.MODEL_DRAFT);
    assertThat(contract.environment()).isEqualTo(Environment.SANDBOX);
    assertThat(
            WORLD.single(
                "select actor_type from fuzegate.task_lifecycle_events where task_id = ?", task))
        .isEqualTo("MODEL");
    // Another tenant cannot clarify or see the draft.
    assertThat(
            rejection(
                () ->
                    tasks.clarify(
                        human(ControlWorld.DAVE),
                        vague.draftId(),
                        proposal(
                            Optional.of(Environment.SANDBOX),
                            List.of("order-A-1"),
                            List.of(),
                            5_000))))
        .isEqualTo(ApprovalRejection.NOT_FOUND);
  }

  @Test
  @Tag("AT-TASK-07")
  @Tag("TINV-04")
  void unauthorizedActivationIsRefusedAndTheDraftStaysADraft() throws SQLException {
    String task = draftTask(tasks);
    TaskImpact impact = tasks.impact(human(ALICE), task);
    assertThat(
            rejection(
                () ->
                    tasks.reviewActivation(
                        human(CAROL), task, impact.digest(), confirm(impact), Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.APPROVER_ROLE_MISSING);
    assertThat(
            rejection(
                () ->
                    tasks.reviewActivation(
                        human(INITIATOR),
                        task,
                        impact.digest(),
                        confirm(impact),
                        Decision.APPROVE)))
        .as("the author of a high-risk draft cannot activate it")
        .isEqualTo(ApprovalRejection.SELF_APPROVAL_FORBIDDEN);
    assertThat(
            rejection(
                () ->
                    tasks.reviewActivation(
                        human(TENANT, ALICE, MfaAssurance.NONE),
                        task,
                        impact.digest(),
                        confirm(impact),
                        Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.MFA_REQUIRED);
    assertThat(
            rejection(
                () ->
                    tasks.reviewActivation(
                        human("user-erin"),
                        task,
                        impact.digest(),
                        confirm(impact),
                        Decision.APPROVE)))
        .as("a reviewer cannot hand out refund authority they do not hold")
        .isEqualTo(ApprovalRejection.NOT_AUTHORIZED);
    assertThat(
            rejection(
                () ->
                    tasks.reviewActivation(
                        human(ALICE), task, impact.digest(), Map.of(), Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.CONFIRMATION_REQUIRED);
    assertThat(
            rejection(
                () ->
                    tasks.reviewActivation(
                        human(ALICE),
                        task,
                        new Digest("sha256:" + "0".repeat(64)),
                        confirm(impact),
                        Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.PREVIEW_CHANGED);
    assertThat(state(task)).isEqualTo("DRAFT");
    assertThat(generation(task)).isEqualTo(1);
    assertThat(WORLD.count("select count(*) from fuzegate.task_reviews where task_id = ?", task))
        .isZero();
    // The database refuses an activation without an approving review, even for the control role,
    // and the control role can never record supervisor or policy transitions.
    assertSqlState(
        "42501",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
                    + " where task_id = ?",
                task));
    assertSqlState(
        "42501",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
                    + " contract_version, from_state, to_state, from_generation, to_generation,"
                    + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
                    + " values (?, ?, ?, 1, 'DRAFT', 'REVOKED', 1, 2, 'SUPERVISOR', 'sup',"
                    + " 'TEST', now(), '\\x7b7d'::bytea)",
                "evt-" + UUID.randomUUID(),
                TENANT,
                task));
  }

  @Test
  @Tag("TINV-06")
  void anAuthorizedReviewerActivatesByCompareAndSet() throws SQLException {
    String task = draftTask(tasks);
    TaskImpact impact = tasks.impact(human(ALICE), task);
    assertThat(impact.confirmationValues())
        .containsEntry(ConfirmationField.TASK, task)
        .containsEntry(ConfirmationField.ENVIRONMENT, "SANDBOX")
        .containsEntry(ConfirmationField.TOTAL_SPEND, "50.00 USD");
    TaskAdministration.ReviewResult result =
        tasks.reviewActivation(
            human(ALICE), task, impact.digest(), confirm(impact), Decision.APPROVE);
    assertThat(result.status()).isEqualTo("ACTIVE");
    assertThat(state(task)).isEqualTo("ACTIVE");
    assertThat(generation(task)).isEqualTo(2);
    assertThat(
            WORLD.query(
                "select actor_type, actor_id, reason_code from fuzegate.task_lifecycle_events"
                    + " where task_id = ? and to_state = 'ACTIVE'",
                task))
        .containsExactly(List.of("AUTHORIZED_HUMAN", ALICE, "ACTIVATED"));
    assertThat(
            WORLD.single("select mfa_assurance from fuzegate.task_reviews where task_id = ?", task))
        .as("a development IdP's MFA is never recorded as enterprise MFA")
        .isEqualTo("DEVELOPMENT_SIMULATED");
    // A second review of the same generation is stale: the impact changed with the generation.
    assertThat(
            rejection(
                () ->
                    tasks.reviewActivation(
                        human(BOB), task, impact.digest(), confirm(impact), Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.CONFLICT);
  }

  @Test
  @Tag("AT-TASK-20")
  void templateBoundsAndCompanyAuthorityAreCheckedAtActivation() throws SQLException {
    // Outside the template: ceilings above its bounds, provisioned directly as a draft.
    TaskContract tooBig =
        TaskFixture.contract(
            TEMPLATE,
            new TaskId("task-" + UUID.randomUUID()),
            1,
            new TenantId(TENANT),
            List.of("order-A-1"),
            TaskFixture.ceilings(30_000, 5_000, 2),
            Instant.now().minusSeconds(60).truncatedTo(ChronoUnit.MILLIS),
            86_400,
            TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, "user-author-01"));
    WORLD.draftTask(tooBig);
    TaskImpact impact = tasks.impact(human(ALICE), tooBig.taskId().value());
    assertThat(
            rejection(
                () ->
                    tasks.reviewActivation(
                        human(ALICE),
                        tooBig.taskId().value(),
                        impact.digest(),
                        confirm(impact),
                        Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.TEMPLATE_BOUNDS);
    assertThat(state(tooBig.taskId().value())).isEqualTo("DRAFT");

    // Company authority: the initiating principal no longer holds refund authority.
    ControlWorld world = new ControlWorld("tasks_policy");
    world.template(TEMPLATE);
    TaskAdministration service = world.tasks(Duration.ZERO);
    String task =
        service
            .draft(
                human(INITIATOR),
                false,
                proposal(Optional.of(Environment.SANDBOX), List.of("order-A-1"), List.of(), 5_000))
            .taskId()
            .orElseThrow();
    world.owner(
        "delete from fuzegate.principal_operation_grants where tenant_id = ? and principal_id = ?"
            + " and operation = 'refund.create'",
        TENANT,
        INITIATOR);
    TaskImpact policyImpact = service.impact(human(ALICE), task);
    assertThat(
            rejection(
                () ->
                    service.reviewActivation(
                        human(ALICE),
                        task,
                        policyImpact.digest(),
                        confirm(policyImpact),
                        Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.POLICY_REFUSED);
  }

  @Test
  @Tag("AT-TASK-25")
  @Tag("TINV-11")
  @Tag("TINV-08")
  void aNarrowingAppliesAtOnceAndVoidsUnclaimedAuthorityWithoutUndoingClaimedAttempts()
      throws SQLException {
    String task = activeTask(tasks);
    TaskContract base = current(task);
    ApprovalService approvals = WORLD.approvals();
    // One pending approval, one approved but unclaimed grant, one claimed grant.
    ApprovalFixture.Refund pending = awaiting(base, 2);
    approvals.open(open(pending));
    ApprovalFixture.Refund unclaimed = awaiting(base, 2);
    approve(approvals, unclaimed);
    ApprovalFixture.Refund claimed = awaiting(base, 2);
    SignedGrant claimedGrant = approve(approvals, claimed);
    try (Connection c = WORLD.connect(DbRole.EXECUTOR)) {
      c.setAutoCommit(false);
      assertThat(
              GrantClaims.claim(
                      c,
                      claimedGrant,
                      new ExecutorId(ControlWorld.EXECUTOR),
                      GrantClaims.firstAttemptId(claimed.action().actionId()))
                  .outcome())
          .isEqualTo(GrantClaims.Outcome.CLAIMED);
      c.commit();
    }
    TaskAdministration.ChangeResult change =
        tasks.proposeChange(human(ALICE), task, next(base, List.of("order-A-1"), 3_000), "narrow");
    assertThat(change.changeClass()).isEqualTo("NARROWING");
    assertThat(change.status()).isEqualTo("PUBLISHED");
    AuthorityInvalidation.Report report = change.invalidation().orElseThrow();
    assertThat(report).isEqualTo(new AuthorityInvalidation.Report(2, 1, 1, 0));
    assertThat(generation(task)).isEqualTo(3);
    assertThat(current(task).contractVersion()).isEqualTo(2);
    assertThat(WORLD.actionState(pending.action().actionId().value())).isEqualTo("DENIED");
    assertThat(
            WORLD.query(
                "select status, status_reason from fuzegate.approval_requests where action_id = ?",
                pending.action().actionId().value()))
        .containsExactly(List.of("INVALIDATED", "TASK_VERSION_CHANGED"));
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.approval_grants where action_id = ?"
                    + " and revoked_at is not null",
                unclaimed.action().actionId().value()))
        .isEqualTo(1);
    // The claimed grant is left to reconciliation: still consumed, not revoked, not "undone".
    assertThat(
            WORLD.query(
                "select consumed_by_attempt_id is not null, revoked_at is null"
                    + " from fuzegate.approval_grants where action_id = ?",
                claimed.action().actionId().value()))
        .containsExactly(List.of(true, true));
    assertThat(WORLD.actionState(claimed.action().actionId().value())).isEqualTo("READY");
    assertThat(
            WORLD.query(
                "select change_class, invalidated_approvals, revoked_grants, claimed_attempts"
                    + " from fuzegate.task_version_publications where task_id = ?",
                task))
        .containsExactly(List.of("NARROWING", 2, 1, 1));
  }

  @Test
  @Tag("TINV-06")
  void anExpansionIsReviewedBySomeoneElseAndPublishedOnlyAfterItsDelay() throws SQLException {
    String task = activeTask(tasks);
    TaskContract base = current(task);
    TaskAdministration.ChangeResult change =
        tasks.proposeChange(
            human(INITIATOR),
            task,
            next(base, List.of("order-A-1", "order-A-2", "order-A-3"), 5_000),
            "one more order");
    assertThat(change.changeClass()).isEqualTo("EXPANSION");
    assertThat(change.status()).isEqualTo("PROPOSED");
    TaskImpact impact = change.impact();
    assertThat(
            rejection(
                () ->
                    tasks.reviewChange(
                        human(INITIATOR),
                        change.changeId(),
                        impact.digest(),
                        confirm(impact),
                        Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.SELF_APPROVAL_FORBIDDEN);
    assertThat(
            rejection(
                () ->
                    tasks.reviewChange(
                        human(ALICE),
                        change.changeId(),
                        impact.digest(),
                        Map.of(),
                        Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.CONFIRMATION_REQUIRED);
    assertThat(
            tasks
                .reviewChange(
                    human(ALICE),
                    change.changeId(),
                    impact.digest(),
                    confirm(impact),
                    Decision.APPROVE)
                .status())
        .isEqualTo("APPROVED");
    assertThat(rejection(() -> tasks.publish(human(ALICE), change.changeId())))
        .isEqualTo(ApprovalRejection.NOT_YET_EFFECTIVE);
    assertThat(current(task).contractVersion()).isEqualTo(1);
    assertThat(generation(task)).isEqualTo(2);

    // With no delay configured (DEV/CI only), the approved expansion publishes at once.
    String other = activeTask(immediate);
    TaskContract otherBase = current(other);
    TaskAdministration.ChangeResult now =
        immediate.proposeChange(
            human(INITIATOR),
            other,
            next(otherBase, List.of("order-A-1", "order-A-2", "order-A-3"), 5_000),
            "one more");
    assertThat(
            immediate
                .reviewChange(
                    human(BOB),
                    now.changeId(),
                    now.impact().digest(),
                    confirm(now.impact()),
                    Decision.APPROVE)
                .status())
        .isEqualTo("PUBLISHED");
    assertThat(current(other).contractVersion()).isEqualTo(2);
  }

  @Test
  @Tag("AT-TASK-11")
  void ofTwoConflictingAmendmentsOnlyTheFirstWinsAndAStaleApprovalIsRefused() throws SQLException {
    String task = activeTask(immediate);
    TaskContract base = current(task);
    TaskAdministration.ChangeResult first =
        immediate.proposeChange(
            human(INITIATOR), task, next(base, List.of("order-A-1"), 3_000), "narrow");
    TaskAdministration.ChangeResult second =
        immediate.proposeChange(
            human(INITIATOR),
            task,
            next(base, List.of("order-A-1", "order-A-2", "order-A-3"), 5_000),
            "widen");
    assertThat(first.status()).isEqualTo("PROPOSED");
    assertThat(second.status()).isEqualTo("PROPOSED");
    assertThat(
            immediate
                .reviewChange(
                    human(ALICE),
                    first.changeId(),
                    first.impact().digest(),
                    confirm(first.impact()),
                    Decision.APPROVE)
                .status())
        .isEqualTo("PUBLISHED");
    assertThat(
            WORLD.single(
                "select status from fuzegate.task_change_requests where change_id = ?",
                second.changeId()))
        .isEqualTo("SUPERSEDED");
    assertThat(
            rejection(
                () ->
                    immediate.reviewChange(
                        human(BOB),
                        second.changeId(),
                        second.impact().digest(),
                        confirm(second.impact()),
                        Decision.APPROVE)))
        .isEqualTo(ApprovalRejection.APPROVAL_CLOSED);
    assertThat(current(task).contractVersion()).isEqualTo(2);
    // A stale change approval written directly is refused by the database.
    TaskAdministration.ChangeResult stale =
        immediate.proposeChange(
            human(INITIATOR),
            task,
            next(current(task), List.of("order-A-1"), 2_000),
            "narrow more");
    WORLD.owner(
        "update fuzegate.tasks set lifecycle_state = 'PAUSED', lifecycle_generation ="
            + " lifecycle_generation + 1 where task_id = ?",
        task);
    WORLD.owner(
        "insert into fuzegate.task_reviews (review_id, tenant_id, task_id, subject, change_id,"
            + " contract_version, contract_digest, base_generation, impact_digest, reviewer_type,"
            + " reviewer_id, decision, idp_issuer, idp_subject, auth_time, mfa_assurance)"
            + " select ?, tenant_id, task_id, 'CHANGE', change_id, base_contract_version,"
            + " base_contract_digest, base_lifecycle_generation, impact_digest,"
            + " 'AUTHORIZED_HUMAN', ?, 'APPROVE', ?, 'sub-alice', now(), 'IDP_ASSERTED'"
            + " from fuzegate.task_change_requests where change_id = ?",
        "rev-" + UUID.randomUUID(),
        ALICE,
        ControlWorld.ISSUER,
        stale.changeId());
    assertSqlState(
        "23514",
        () ->
            WORLD.owner(
                "update fuzegate.task_change_requests set status = 'APPROVED' where change_id = ?",
                stale.changeId()));
    assertThat(
            immediate
                .reviewChange(
                    human(ALICE),
                    stale.changeId(),
                    stale.impact().digest(),
                    confirm(stale.impact()),
                    Decision.APPROVE)
                .status())
        .isEqualTo("SUPERSEDED");
  }

  @Test
  @Tag("AT-TASK-13")
  void pausingVoidsPendingApprovalsAndResumingNeedsAFreshReview() throws SQLException {
    String task = activeTask(tasks);
    TaskContract base = current(task);
    ApprovalService approvals = WORLD.approvals();
    ApprovalFixture.Refund pending = awaiting(base, 2);
    approvals.open(open(pending));
    AuthorityInvalidation.Report report =
        tasks.transition(human(INITIATOR), task, TaskLifecycleState.PAUSED, "OPERATOR_PAUSE");
    assertThat(report.invalidatedApprovals()).isEqualTo(1);
    assertThat(state(task)).isEqualTo("PAUSED");
    assertThat(WORLD.actionState(pending.action().actionId().value())).isEqualTo("DENIED");
    assertThat(
            rejection(
                () -> tasks.transition(human(CAROL), task, TaskLifecycleState.REVOKED, "NOPE")))
        .isEqualTo(ApprovalRejection.NOT_AUTHORIZED);
    TaskImpact impact = tasks.impact(human(ALICE), task);
    assertThat(impact.body().get("kind").orElseThrow().toString()).contains("RESUMPTION");
    assertThat(
            tasks
                .reviewActivation(
                    human(ALICE), task, impact.digest(), confirm(impact), Decision.APPROVE)
                .status())
        .isEqualTo("ACTIVE");
    assertThat(generation(task)).isEqualTo(4);
    // The old request stays void: nothing is revived by resuming.
    assertThat(
            WORLD.single(
                "select status from fuzegate.approval_requests where action_id = ?",
                pending.action().actionId().value()))
        .isEqualTo("INVALIDATED");
    tasks.transition(human(ALICE), task, TaskLifecycleState.REVOKED, "OPERATOR_REVOKE");
    assertThat(
            rejection(
                () -> tasks.transition(human(ALICE), task, TaskLifecycleState.PAUSED, "AGAIN")))
        .as("terminal states cannot change")
        .isEqualTo(ApprovalRejection.CONFLICT);
  }

  @Test
  @Tag("AT-TASK-20")
  void aTrustedWorkflowActivatesOnlyInsideTheAutomationBounds() throws SQLException {
    TaskAdministration.WorkflowCaller workflow =
        new TaskAdministration.WorkflowCaller(new TenantId(TENANT), "wf-ticket-triage");
    TaskAdministration.WorkflowResult small =
        tasks.instantiate(
            workflow,
            "key-small",
            new PrincipalId(INITIATOR),
            proposal(Optional.of(Environment.SANDBOX), List.of("order-A-1"), List.of(), 4_000));
    assertThat(small.activated()).isTrue();
    assertThat(state(small.draft().taskId().orElseThrow())).isEqualTo("ACTIVE");
    TaskAdministration.WorkflowResult big =
        tasks.instantiate(
            workflow,
            "key-big",
            new PrincipalId(INITIATOR),
            proposal(Optional.of(Environment.SANDBOX), List.of("order-A-1"), List.of(), 8_000));
    assertThat(big.activated()).isFalse();
    assertThat(state(big.draft().taskId().orElseThrow())).isEqualTo("DRAFT");
    assertThat(
            rejection(
                () ->
                    tasks.instantiate(
                        new TaskAdministration.WorkflowCaller(new TenantId(TENANT), "wf-unknown"),
                        "key-unknown",
                        new PrincipalId(INITIATOR),
                        proposal(
                            Optional.of(Environment.SANDBOX),
                            List.of("order-A-1"),
                            List.of(),
                            1_000))))
        .isEqualTo(ApprovalRejection.NOT_AUTHORIZED);
  }

  // ---------------------------------------------------------------------------------------------

  private static ApprovalFixture.Refund awaiting(TaskContract task, long generation)
      throws SQLException {
    ApprovalFixture.Refund refund = ControlWorld.fixture(task, generation).build();
    WORLD.awaitingApproval(refund);
    return refund;
  }

  private static ApprovalService.OpenRequest open(ApprovalFixture.Refund r) {
    return new ApprovalService.OpenRequest(
        r.envelope(), r.action(), r.refund(), r.decision(), Optional.empty());
  }

  private static SignedGrant approve(ApprovalService approvals, ApprovalFixture.Refund r)
      throws SQLException {
    String id = approvals.open(open(r)).approvalId();
    approvals.decide(
        human(BOB),
        id,
        Decision.APPROVE,
        r.preview().digest(),
        Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "25.00 USD"));
    WORLD.moveAction(r.action().actionId().value(), "READY");
    List<Object> row =
        WORLD
            .query(
                "select canonical_body, signing_key_id, signature from fuzegate.approval_grants"
                    + " where approval_id = ?",
                id)
            .get(0);
    return new SignedGrant(
        Contracts.parseTrusted(
            (byte[]) row.get(0), ApprovalGrant.SCHEMA, ApprovalGrant::fromFields),
        (String) row.get(1),
        (String) row.get(2));
  }

  interface Sql {
    void run() throws SQLException;
  }

  private static void assertSqlState(String state, Sql sql) {
    assertThatThrownBy(sql::run)
        .isInstanceOf(SQLException.class)
        .extracting(e -> ((SQLException) e).getSQLState())
        .isEqualTo(state);
  }
}
