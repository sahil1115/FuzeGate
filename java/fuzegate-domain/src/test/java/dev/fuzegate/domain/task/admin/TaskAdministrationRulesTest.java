package dev.fuzegate.domain.task.admin;

import static dev.fuzegate.domain.task.admin.TaskFixture.ceilings;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.domain.task.admin.DraftAssessment.Clarification;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Template bounds (AT-TASK-20), draft clarification (AT-TASK-21, AT-TASK-22, TINV-04), change
 * classification (AT-TASK-11) and review requirements by risk (TINV-09, TINV-10).
 */
class TaskAdministrationRulesTest {

  private static final TaskTemplate TEMPLATE = TaskFixture.template(TaskFixture.TENANT);

  private static TaskContract contract(List<String> orders, long total) {
    return TaskFixture.contract(TEMPLATE, orders, ceilings(total, Math.min(total, 5_000), 2));
  }

  private static TaskContract next(TaskContract base, TaskContract shape) {
    return TaskFixture.contract(
        TEMPLATE,
        base.taskId(),
        base.contractVersion() + 1,
        base.tenant(),
        shape.resources().stream()
            .filter(r -> r.kind() == ResourceKind.ORDER)
            .map(r -> r.resourceId().orElseThrow().value())
            .toList(),
        shape.ceilings(),
        base.validity().notBefore(),
        Duration.between(base.validity().notBefore(), shape.validity().expiresAt()).toSeconds(),
        base.provenance().createdBy());
  }

  // --- template bounds -------------------------------------------------------------------------

  @Test
  @Tag("AT-TASK-20")
  void aContractWithinItsTemplatePassesAndOneOutsideIsNamed() {
    assertThat(TemplateBounds.violations(contract(List.of("order-A-1"), 5_000), TEMPLATE))
        .isEmpty();
    assertThat(TemplateBounds.violations(contract(List.of("order-A-1"), 30_000), TEMPLATE))
        .contains("ceilings.max_total_spend");
    TaskContract foreignTemplate =
        TaskFixture.contract(
            TaskFixture.template(new TenantId("tenant-other")),
            List.of("order-A-1"),
            ceilings(5_000, 5_000, 2));
    assertThat(TemplateBounds.violations(foreignTemplate, TEMPLATE))
        .contains("provenance", "tenant");
  }

  @Test
  @Tag("AT-TASK-20")
  void automationBoundsAreNarrowerThanTheTemplate() {
    assertThat(TemplateBounds.withinAutomation(contract(List.of("order-A-1"), 5_000), TEMPLATE))
        .isTrue();
    // Inside the template but above the automation spend bound: a human must activate.
    TaskContract bigger = contract(List.of("order-A-1"), 8_000);
    assertThat(TemplateBounds.violations(bigger, TEMPLATE)).isEmpty();
    assertThat(TemplateBounds.withinAutomation(bigger, TEMPLATE)).isFalse();
  }

  @Test
  void automationBoundsOutsideTheTemplateAreRefused() {
    assertThatThrownBy(
            () ->
                new TaskTemplate(
                    TEMPLATE.tenant(),
                    new TemplateId("tmpl-bad"),
                    1,
                    List.of(Environment.SANDBOX),
                    List.of(Operation.SUPPORT_READ),
                    List.of(ResourceKind.TICKET),
                    4,
                    ceilings(1_000, 1_000, 1),
                    3_600,
                    List.of(),
                    new TaskTemplate.Automation(
                        true,
                        List.of(Operation.REFUND_CREATE),
                        List.of(Environment.SANDBOX),
                        ceilings(1_000, 1_000, 1),
                        3_600,
                        4)))
        .hasMessageContaining("automation");
  }

  // --- drafts ----------------------------------------------------------------------------------

  private static TaskDraftProposal draft(
      List<Operation> ops,
      Optional<Environment> env,
      List<ResourceScope> resources,
      List<String> unresolved) {
    return new TaskDraftProposal(
        TEMPLATE.id(),
        TEMPLATE.version(),
        "Please sort out the refund thing for the customer",
        ops,
        env,
        resources,
        unresolved,
        Optional.of(new DestinationRules(List.of(DestinationClass.PAYMENT_PROVIDER), List.of())),
        Optional.of(ceilings(5_000, 5_000, 2)),
        Optional.of(86_400L),
        List.of(new WorkloadBinding(TaskFixture.WORKLOAD, Optional.empty())),
        List.of());
  }

  @Test
  @Tag("AT-TASK-21")
  void missingOrAmbiguousEffectTargetOrEnvironmentNeedsClarification() {
    assertThat(
            DraftAssessment.assess(
                draft(List.of(), Optional.empty(), List.of(), List.of("the customer's orders")),
                TEMPLATE))
        .contains(
            Clarification.EFFECT_MISSING,
            Clarification.TARGET_MISSING,
            Clarification.TARGET_AMBIGUOUS,
            Clarification.ENVIRONMENT_MISSING);
    assertThat(
            DraftAssessment.assess(
                draft(
                    List.of(Operation.CUSTOMER_REPLY),
                    Optional.of(Environment.PRODUCTION),
                    List.of(ResourceScope.exact(ResourceKind.ORDER, "order-A-1")),
                    List.of()),
                TEMPLATE))
        .contains(Clarification.EFFECT_AMBIGUOUS, Clarification.ENVIRONMENT_AMBIGUOUS);
  }

  /** AT-TASK-22: nothing silently defaults to all resources or to production. */
  @Test
  @Tag("AT-TASK-22")
  void aVagueDraftNeverBecomesAContract() {
    TaskDraftProposal vague =
        draft(
            List.of(Operation.REFUND_CREATE),
            Optional.empty(),
            List.of(),
            List.of("all customers"));
    assertThatThrownBy(
            () ->
                DraftAssessment.contract(
                    vague,
                    TEMPLATE,
                    new TaskId("task-x"),
                    TEMPLATE.tenant(),
                    TaskFixture.INITIATOR,
                    TaskActor.of(TaskActorType.MODEL, "model-draft"),
                    Instant.parse("2026-09-25T00:00:00.000Z")))
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  @Tag("AT-TASK-07")
  void aModelOrAgentDraftIsRecordedAsAModelDraftWithTheTemplateObligations() {
    TaskDraftProposal complete =
        draft(
            List.of(Operation.REFUND_CREATE),
            Optional.of(Environment.SANDBOX),
            List.of(ResourceScope.exact(ResourceKind.ORDER, "order-A-1")),
            List.of());
    assertThat(DraftAssessment.assess(complete, TEMPLATE)).isEmpty();
    for (TaskActorType author : List.of(TaskActorType.MODEL, TaskActorType.AGENT)) {
      TaskContract contract =
          DraftAssessment.contract(
              complete,
              TEMPLATE,
              new TaskId("task-model"),
              TEMPLATE.tenant(),
              TaskFixture.INITIATOR,
              new TaskActor(author, Optional.of(new PrincipalId("user-submitter"))),
              Instant.parse("2026-09-25T00:00:00.000Z"));
      assertThat(contract.provenance().channel()).isEqualTo(CreationChannel.MODEL_DRAFT);
      assertThat(contract.provenance().createdBy().type()).isEqualTo(TaskActorType.MODEL);
      assertThat(contract.approvalObligations()).containsExactly(TaskFixture.PRIVILEGED_REFUNDS);
      assertThat(TemplateBounds.violations(contract, TEMPLATE)).isEmpty();
    }
  }

  @Test
  void draftsAboveTheTemplateBoundsNeedClarification() {
    TaskDraftProposal big =
        new TaskDraftProposal(
            TEMPLATE.id(),
            TEMPLATE.version(),
            "x",
            List.of(Operation.SUPPORT_READ),
            Optional.of(Environment.SANDBOX),
            List.of(ResourceScope.exact(ResourceKind.TICKET, "ticket-1")),
            List.of(),
            Optional.empty(),
            Optional.of(ceilings(50_000, 5_000, 2)),
            Optional.of(30L * 24 * 3600),
            List.of(new WorkloadBinding(TaskFixture.WORKLOAD, Optional.empty())),
            List.of());
    assertThat(DraftAssessment.assess(big, TEMPLATE))
        .contains(Clarification.CEILINGS_ABOVE_TEMPLATE, Clarification.VALIDITY_ABOVE_TEMPLATE);
  }

  // --- change classification -------------------------------------------------------------------

  @Test
  @Tag("AT-TASK-11")
  void removingTargetsOrLoweringCeilingsIsNarrowing() {
    TaskContract base = contract(List.of("order-A-1", "order-A-2"), 5_000);
    ContractChange change =
        ContractChange.classify(base, next(base, contract(List.of("order-A-1"), 3_000)));
    assertThat(change.changeClass()).isEqualTo(ContractChange.ChangeClass.NARROWING);
    assertThat(change.widened()).isEmpty();
    assertThat(change.narrowed()).contains("resources", "ceilings");
  }

  @Test
  @Tag("AT-TASK-11")
  void anyWideningIsAnExpansionEvenWhenOtherDimensionsNarrow() {
    TaskContract base = contract(List.of("order-A-1"), 5_000);
    ContractChange change =
        ContractChange.classify(base, next(base, contract(List.of("order-A-2"), 3_000)));
    assertThat(change.changeClass()).isEqualTo(ContractChange.ChangeClass.EXPANSION);
    assertThat(change.widened()).containsExactly("resources");
    ContractChange raise =
        ContractChange.classify(base, next(base, contract(List.of("order-A-1"), 8_000)));
    assertThat(raise.widened()).containsExactly("ceilings.max_total_spend");
  }

  @Test
  void aLongerValidityIsAnExpansion() {
    TaskContract base = contract(List.of("order-A-1"), 5_000);
    TaskContract longer =
        TaskFixture.contract(
            TEMPLATE,
            base.taskId(),
            2,
            base.tenant(),
            List.of("order-A-1"),
            base.ceilings(),
            base.validity().notBefore(),
            2 * 86_400,
            base.provenance().createdBy());
    assertThat(ContractChange.classify(base, longer).widened()).contains("validity");
    assertThat(new ValidityWindow(base.validity().notBefore(), base.validity().expiresAt()))
        .isEqualTo(base.validity());
  }

  @Test
  void anAmendmentCannotBecomeAnotherTask() {
    TaskContract base = contract(List.of("order-A-1"), 5_000);
    TaskContract other =
        TaskFixture.contract(
            TEMPLATE,
            new TaskId("task-other"),
            2,
            base.tenant(),
            List.of("order-A-1"),
            base.ceilings(),
            base.validity().notBefore(),
            86_400,
            base.provenance().createdBy());
    assertThatThrownBy(() -> ContractChange.classify(base, other))
        .isInstanceOf(IllegalArgumentException.class);
  }

  // --- review requirements and impact ----------------------------------------------------------

  @Test
  void effectTasksAreHighRiskWithSeparationOfDutiesMfaAndTypedFields() {
    TaskContract refunds = contract(List.of("order-A-1"), 5_000);
    TaskReviewRequirement activation = TaskReviewRequirement.activation(refunds);
    assertThat(activation.risk()).isEqualTo(TaskReviewRequirement.Risk.HIGH);
    assertThat(activation.votes().selfApprovalAllowed()).isFalse();
    assertThat(activation.votes().mfaRequired()).isTrue();
    assertThat(activation.votes().typedConfirmation())
        .containsExactly(
            ConfirmationField.TASK, ConfirmationField.ENVIRONMENT, ConfirmationField.TOTAL_SPEND);
    TaskReviewRequirement expansion =
        TaskReviewRequirement.change(
            ContractChange.classify(
                refunds, next(refunds, contract(List.of("order-A-1", "order-A-2"), 5_000))),
            refunds,
            Duration.ofMinutes(30));
    assertThat(expansion.kind()).isEqualTo(TaskReviewRequirement.Kind.EXPANSION);
    assertThat(expansion.delay()).isEqualTo(Duration.ofMinutes(30));
    TaskReviewRequirement narrowing =
        TaskReviewRequirement.change(
            ContractChange.classify(refunds, next(refunds, contract(List.of("order-A-1"), 1_000))),
            refunds,
            Duration.ofMinutes(30));
    assertThat(narrowing.delay()).isZero();
    assertThat(narrowing.votes().selfApprovalAllowed()).isTrue();
  }

  @Test
  @Tag("AT-TASK-21")
  void theImpactShowsBeforeAndAfterPermissionsFromTrustedDataOnly() {
    TaskContract base = contract(List.of("order-A-1"), 5_000);
    TaskContract wider = next(base, contract(List.of("order-A-1", "order-A-2"), 8_000));
    ContractChange change = ContractChange.classify(base, wider);
    TaskImpact impact =
        TaskImpact.of(
            Optional.of(base),
            wider,
            2,
            Optional.of(change),
            TaskReviewRequirement.change(change, wider, Duration.ofMinutes(15)));
    String text = CanonicalJson.string(impact.body());
    assertThat(text)
        .contains("\"change_class\":\"EXPANSION\"")
        .contains("order-A-2")
        .contains("\"delay_seconds\":900")
        .contains(TaskImpact.OBJECTIVE_LABEL);
    assertThat(impact.body().get("before")).isPresent();
    assertThat(impact.confirmationValues())
        .containsEntry(ConfirmationField.TOTAL_SPEND, "80.00 USD")
        .containsEntry(ConfirmationField.TASK, base.taskId().value());
    TaskImpact again =
        TaskImpact.of(
            Optional.of(base),
            wider,
            2,
            Optional.of(change),
            TaskReviewRequirement.change(change, wider, Duration.ofMinutes(15)));
    assertThat(again.digest()).isEqualTo(impact.digest());
    TaskImpact otherGeneration =
        TaskImpact.of(
            Optional.of(base),
            wider,
            3,
            Optional.of(change),
            TaskReviewRequirement.change(change, wider, Duration.ofMinutes(15)));
    assertThat(otherGeneration.digest()).isNotEqualTo(impact.digest());
  }
}
