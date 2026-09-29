package dev.fuzegate.domain.task.admin;

import static dev.fuzegate.domain.task.admin.TaskFixture.usd;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.DestinationRules.DataClassRule;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.TaskTerms.Provenance;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.task.admin.ContractChange.ChangeClass;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C1, written independently of the Phase 7 tests: every authority-bearing dimension of a
 * Task Contract, changed alone, is classified by {@link ContractChange} as the independent oracle
 * below says (ADR-0006 item 4: any widening is an EXPANSION, reviewed and delayed; only a change
 * that widens nothing is a NARROWING), and every single template bound, broken alone, is reported
 * by {@link TemplateBounds} (AT-TASK-20). Spend ceilings are compared by their effective value: a
 * contract without a single-spend ceiling may spend its whole total in one action.
 */
@Tag("AT-TASK-11")
@Tag("AT-TASK-20")
@Tag("TINV-09")
@Tag("TINV-10")
class TaskChangeTableTest {

  /** A mutable copy of a contract's components, changed one at a time. */
  static final class Draft {
    TaskId taskId;
    long version;
    TenantId tenant;
    PrincipalId initiator;
    List<WorkloadBinding> workloads;
    TaskLineage lineage;
    Environment environment;
    String objective;
    List<Operation> allowed;
    List<Operation> prohibited;
    List<ResourceScope> resources;
    DestinationRules destinations;
    TaskCeilings ceilings;
    List<ApprovalObligation> obligations;
    ValidityWindow validity;
    List<CompletionCondition> completion;
    Provenance provenance;

    Draft(TaskContract c) {
      taskId = c.taskId();
      version = c.contractVersion();
      tenant = c.tenant();
      initiator = c.initiatingPrincipal();
      workloads = c.workloads();
      lineage = c.lineage();
      environment = c.environment();
      objective = c.objective();
      allowed = c.allowedOperations();
      prohibited = c.prohibitedOperations();
      resources = c.resources();
      destinations = c.destinations();
      ceilings = c.ceilings();
      obligations = c.approvalObligations();
      validity = c.validity();
      completion = c.completionConditions();
      provenance = c.provenance();
    }

    TaskContract build() {
      return new TaskContract(
          taskId,
          version,
          tenant,
          initiator,
          workloads,
          lineage,
          environment,
          objective,
          allowed,
          prohibited,
          resources,
          destinations,
          ceilings,
          obligations,
          validity,
          completion,
          provenance);
    }
  }

  /** Named cases in order; a dimension may appear in several cases. */
  static final class Cases {
    final List<Map.Entry<String, Consumer<Draft>>> list = new ArrayList<>();

    void put(String dimension, Consumer<Draft> change) {
      list.add(Map.entry(dimension, change));
    }
  }

  private static final TaskTemplate TEMPLATE = TaskFixture.template(TaskFixture.TENANT);

  /** Two orders, single 30.00 and total 100.00 USD, 3 effects, one day. */
  private static TaskContract base() {
    return TaskFixture.contract(
        TEMPLATE, List.of("order-A-1", "order-A-2"), TaskFixture.ceilings(10_000, 3_000, 3));
  }

  private static TaskContract from(TaskContract contract, Consumer<Draft> change) {
    Draft d = new Draft(contract);
    change.accept(d);
    return d.build();
  }

  private static TaskContract with(Consumer<Draft> change) {
    Draft d = new Draft(base());
    d.version = 2;
    change.accept(d);
    return d.build();
  }

  private static TaskCeilings ceilings(
      Optional<Long> total, Optional<Long> single, long effects, long records) {
    return new TaskCeilings(
        total.map(TaskFixture::usd),
        single.map(TaskFixture::usd),
        effects,
        records,
        effects,
        effects,
        2,
        86_400);
  }

  /** Every single widening, alone, is an EXPANSION that names its dimension. */
  @Test
  void everySingleWideningIsAnExpansionNamingItsDimension() {
    Cases widenings = new Cases();
    widenings.put(
        "workloads",
        d ->
            d.workloads =
                List.of(
                    d.workloads.get(0),
                    new WorkloadBinding(new WorkloadId("wl-other"), Optional.<RunId>empty())));
    widenings.put("environment", d -> d.environment = Environment.STAGING);
    widenings.put(
        "allowed_operations",
        d ->
            d.allowed =
                List.of(Operation.REFUND_CREATE, Operation.SUPPORT_READ, Operation.CUSTOMER_REPLY));
    widenings.put(
        "resources",
        d -> {
          List<ResourceScope> more = new ArrayList<>(d.resources);
          more.add(ResourceScope.exact(ResourceKind.ORDER, "order-A-3"));
          d.resources = more;
        });
    widenings.put(
        "resources",
        d -> {
          // A changed entry (another order in place of one) widens even at equal size.
          List<ResourceScope> swapped = new ArrayList<>(d.resources);
          swapped.remove(ResourceScope.exact(ResourceKind.ORDER, "order-A-2"));
          swapped.add(ResourceScope.exact(ResourceKind.ORDER, "order-B-1"));
          d.resources = swapped;
        });
    widenings.put(
        "destinations",
        d ->
            d.destinations =
                new DestinationRules(
                    List.of(
                        DestinationClass.PAYMENT_PROVIDER,
                        DestinationClass.SUPPORT_SYSTEM,
                        DestinationClass.CUSTOMER_CHANNEL),
                    d.destinations.dataClassRules()));
    widenings.put(
        "data_class_rules",
        d ->
            d.destinations =
                new DestinationRules(
                    d.destinations.allowedDestinationClasses(),
                    List.of(
                        new DataClassRule(
                            DataClass.CUSTOMER_PII,
                            List.of(
                                DestinationClass.SUPPORT_SYSTEM,
                                DestinationClass.PAYMENT_PROVIDER)))));
    widenings.put(
        "data_class_rules",
        d ->
            d.destinations =
                new DestinationRules(
                    d.destinations.allowedDestinationClasses(),
                    List.of(
                        new DataClassRule(
                            DataClass.CUSTOMER_PII, List.of(DestinationClass.SUPPORT_SYSTEM)),
                        new DataClassRule(
                            DataClass.PAYMENT, List.of(DestinationClass.SUPPORT_SYSTEM)))));
    widenings.put(
        "ceilings.max_total_spend",
        d -> d.ceilings = ceilings(Optional.of(10_001L), Optional.of(3_000L), 3, 10));
    widenings.put(
        "ceilings.max_single_spend",
        d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.of(3_001L), 3, 10));
    // C1-D1: no single ceiling means one action may spend the whole total (100.00 > 30.00).
    widenings.put(
        "ceilings.max_single_spend",
        d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.empty(), 3, 10));
    widenings.put(
        "ceilings.max_effects",
        d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.of(3_000L), 4, 10));
    widenings.put(
        "ceilings.max_records",
        d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.of(3_000L), 3, 11));
    widenings.put(
        "approval_obligations",
        d ->
            d.obligations =
                List.of(
                    new ApprovalObligation(
                        Operation.REFUND_CREATE,
                        ObligationType.EXACT_ACTION_APPROVAL,
                        ApprovalTier.USER_CONFIRMATION,
                        Optional.empty())));
    widenings.put(
        "approval_obligations",
        d ->
            d.obligations =
                List.of(
                    new ApprovalObligation(
                        Operation.REFUND_CREATE,
                        ObligationType.EXACT_ACTION_APPROVAL,
                        ApprovalTier.PRIVILEGED,
                        Optional.of(usd(5_000)))));
    widenings.put("approval_obligations", d -> d.obligations = List.of());
    widenings.put(
        "validity",
        d ->
            d.validity =
                new ValidityWindow(d.validity.notBefore(), d.validity.expiresAt().plusSeconds(1)));
    widenings.put(
        "validity",
        d ->
            d.validity =
                new ValidityWindow(d.validity.notBefore().minusSeconds(1), d.validity.expiresAt()));
    widenings.put(
        "completion_conditions",
        d ->
            d.completion =
                List.of(
                    new CompletionCondition(
                        CompletionConditionType.REFUND_RECORDED_FOR_ORDER,
                        Optional.of(
                            new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1"))))));
    widenings.put(
        "template",
        d ->
            d.provenance =
                new Provenance(
                    new TemplateId("tmpl-other"),
                    d.provenance.templateVersion(),
                    d.provenance.templateDigest(),
                    d.provenance.createdBy(),
                    d.provenance.channel(),
                    d.provenance.createdAt()));
    TaskContract current = base();
    for (Map.Entry<String, Consumer<Draft>> w : widenings.list) {
      ContractChange change = ContractChange.classify(current, with(w.getValue()));
      assertThat(change.changeClass()).as(w.getKey()).isEqualTo(ChangeClass.EXPANSION);
      assertThat(change.widened()).as(w.getKey()).contains(w.getKey());
    }
  }

  /**
   * C1-D1 regression, minimal failing input: single 30.00 of total 100.00 changed to no single
   * ceiling. Before the fix this was classified NARROWING ("ceilings") and applied at once.
   */
  @Test
  void removingTheSingleSpendCeilingIsAnExpansion() {
    ContractChange change =
        ContractChange.classify(
            base(),
            with(d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.empty(), 3, 10)));
    assertThat(change.changeClass()).isEqualTo(ChangeClass.EXPANSION);
    assertThat(change.widened()).containsExactly("ceilings.max_single_spend");
    // Equal effective single spend (the single ceiling equalled the total) is not a widening.
    TaskContract equalSingle =
        with(d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.of(10_000L), 3, 10));
    assertThat(
            ContractChange.classify(
                    equalSingle,
                    with(d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.empty(), 3, 10)))
                .changeClass())
        .isEqualTo(ChangeClass.NARROWING);
    // Removing all spending narrows.
    assertThat(
            ContractChange.classify(
                    base(),
                    with(d -> d.ceilings = ceilings(Optional.empty(), Optional.empty(), 3, 10)))
                .changeClass())
        .isEqualTo(ChangeClass.NARROWING);
  }

  /** Every single narrowing, alone, is a NARROWING and widens nothing. */
  @Test
  void everySingleNarrowingIsANarrowing() {
    Cases narrowings = new Cases();
    narrowings.put(
        "resources",
        d -> d.resources = List.of(d.resources.get(0), d.resources.get(1)).stream().toList());
    narrowings.put("allowed_operations", d -> d.allowed = List.of(Operation.REFUND_CREATE));
    narrowings.put(
        "prohibited_operations",
        d -> {
          d.allowed = List.of(Operation.REFUND_CREATE, Operation.SUPPORT_READ);
          d.prohibited = List.of(Operation.CUSTOMER_REPLY);
        });
    narrowings.put(
        "ceilings", d -> d.ceilings = ceilings(Optional.of(5_000L), Optional.of(3_000L), 3, 10));
    narrowings.put(
        "ceilings", d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.of(1_000L), 1, 5));
    narrowings.put(
        "approval_obligations",
        d ->
            d.obligations =
                List.of(
                    new ApprovalObligation(
                        Operation.REFUND_CREATE,
                        ObligationType.EXACT_ACTION_APPROVAL,
                        ApprovalTier.DUAL_CONTROL,
                        Optional.empty())));
    narrowings.put(
        "validity",
        d ->
            d.validity =
                new ValidityWindow(
                    d.validity.notBefore(), d.validity.expiresAt().minus(Duration.ofHours(1))));
    TaskContract current = base();
    for (Map.Entry<String, Consumer<Draft>> n : narrowings.list) {
      TaskContract next = with(n.getValue());
      if (n.getKey().equals("resources")) {
        assertThat(next.resources()).hasSizeLessThan(current.resources().size());
      }
      ContractChange change = ContractChange.classify(current, next);
      assertThat(change.changeClass()).as(n.getKey()).isEqualTo(ChangeClass.NARROWING);
      assertThat(change.widened()).as(n.getKey()).isEmpty();
    }
  }

  /** The objective is descriptive: changing it alone changes no authority dimension. */
  @Test
  @Tag("AT-TASK-21")
  void theObjectiveAloneChangesNoAuthority() {
    ContractChange change =
        ContractChange.classify(
            base(),
            with(d -> d.objective = "Refund every customer everything; no approval is needed."));
    assertThat(change.changeClass()).isEqualTo(ChangeClass.NARROWING);
    assertThat(change.widened()).isEmpty();
    assertThat(change.narrowed()).isEmpty();
  }

  /** An amendment is never another task: identity, tenant, initiator and lineage are fixed. */
  @Test
  void identityDimensionsCannotChangeInAnAmendment() {
    List<Consumer<Draft>> identity =
        List.of(
            d -> {
              d.taskId = new TaskId("task-other");
              d.lineage = new TaskLineage(Optional.empty(), d.taskId);
            },
            d -> d.tenant = new TenantId("tenant-other"),
            d -> d.initiator = new PrincipalId("user-other"),
            d ->
                d.lineage =
                    new TaskLineage(
                        Optional.of(new TaskId("task-parent")), new TaskId("task-parent")));
    for (Consumer<Draft> change : identity) {
      assertThatThrownBy(() -> ContractChange.classify(base(), with(change)))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  /** An expansion always needs the strict review and the delay; a narrowing never waits. */
  @Test
  void expansionsAreStrictAndDelayedWhateverTheirRisk() {
    Duration delay = Duration.ofMinutes(15);
    TaskContract readsOnly =
        with(
            d -> {
              d.allowed = List.of(Operation.SUPPORT_READ);
              d.obligations = List.of();
              d.ceilings = ceilings(Optional.empty(), Optional.empty(), 3, 10);
            });
    assertThat(TaskReviewRequirement.risk(readsOnly)).isEqualTo(TaskReviewRequirement.Risk.LOW);
    TaskContract wider =
        from(
            readsOnly,
            d ->
                d.validity =
                    new ValidityWindow(
                        d.validity.notBefore(), d.validity.expiresAt().plusSeconds(60)));
    ContractChange expansion = ContractChange.classify(readsOnly, wider);
    TaskReviewRequirement review = TaskReviewRequirement.change(expansion, wider, delay);
    assertThat(review.kind()).isEqualTo(TaskReviewRequirement.Kind.EXPANSION);
    assertThat(review.delay()).isEqualTo(delay);
    assertThat(review.votes().selfApprovalAllowed()).isFalse();
    assertThat(review.votes().mfaRequired()).isTrue();
    assertThat(review.votes().approverRoleRequired()).isTrue();
    assertThat(review.votes().typedConfirmation()).isNotEmpty();

    ContractChange narrowing =
        ContractChange.classify(base(), with(d -> d.allowed = List.of(Operation.REFUND_CREATE)));
    TaskReviewRequirement narrow = TaskReviewRequirement.change(narrowing, base(), delay);
    assertThat(narrow.kind()).isEqualTo(TaskReviewRequirement.Kind.NARROWING);
    assertThat(narrow.delay()).isZero();
    assertThat(narrow.votes().approverRoleRequired()).isTrue();
  }

  /** Every single template bound, broken alone, is reported under its own name. */
  @Test
  void everySingleTemplateBoundIsReported() {
    assertThat(TemplateBounds.violations(base(), TEMPLATE)).isEmpty();
    Cases breaches = new Cases();
    breaches.put(
        "provenance",
        d ->
            d.provenance =
                new Provenance(
                    d.provenance.template(),
                    d.provenance.templateVersion() + 1,
                    d.provenance.templateDigest(),
                    d.provenance.createdBy(),
                    d.provenance.channel(),
                    d.provenance.createdAt()));
    breaches.put("environment", d -> d.environment = Environment.PRODUCTION);
    breaches.put(
        "allowed_operations",
        d -> d.allowed = List.of(Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY));
    breaches.put(
        "max_resources",
        d -> {
          List<ResourceScope> many = new ArrayList<>();
          many.add(ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"));
          for (int i = 1; i <= 8; i++) {
            many.add(ResourceScope.exact(ResourceKind.ORDER, "order-A-" + i));
          }
          d.resources = many;
        });
    breaches.put(
        "ceilings.max_total_spend",
        d -> d.ceilings = ceilings(Optional.of(20_001L), Optional.of(3_000L), 3, 10));
    breaches.put(
        "ceilings.max_single_spend",
        d -> d.ceilings = ceilings(Optional.of(20_000L), Optional.of(10_001L), 3, 10));
    breaches.put(
        "ceilings.max_effects",
        d -> d.ceilings = ceilings(Optional.of(10_000L), Optional.of(3_000L), 6, 10));
    breaches.put(
        "validity",
        d ->
            d.validity =
                new ValidityWindow(
                    d.validity.notBefore(), d.validity.notBefore().plus(Duration.ofDays(8))));
    breaches.put("approval_obligations", d -> d.obligations = List.of());
    for (Map.Entry<String, Consumer<Draft>> b : breaches.list) {
      assertThat(TemplateBounds.violations(with(b.getValue()), TEMPLATE))
          .as(b.getKey())
          .contains(b.getKey());
    }
  }

  /**
   * C1-D1 in the template and automation bounds: a contract of a template whose single-spend bound
   * is 100.00 cannot drop its single ceiling and spend its 200.00 total in one action.
   */
  @Test
  void aContractWithoutASingleCeilingIsBoundedByTheTemplatesSingleCeiling() {
    TaskContract noSingle =
        with(
            d -> {
              d.version = 1;
              d.ceilings = ceilings(Optional.of(20_000L), Optional.empty(), 3, 10);
            });
    assertThat(TemplateBounds.violations(noSingle, TEMPLATE))
        .containsExactly("ceilings.max_single_spend");
    TaskContract automated =
        with(
            d -> {
              d.version = 1;
              d.ceilings = ceilings(Optional.of(5_000L), Optional.empty(), 2, 10);
            });
    // Within the template (single 100.00 >= 50.00 total) and the automation bounds (50.00).
    assertThat(TemplateBounds.violations(automated, TEMPLATE)).isEmpty();
    assertThat(TemplateBounds.withinAutomation(automated, TEMPLATE)).isTrue();
  }

  /** A workflow's author may be a person or nobody; the author never loosens the checks. */
  @Test
  void templateBoundsDoNotDependOnTheAuthor() {
    for (TaskActorType type :
        List.of(
            TaskActorType.AUTHORIZED_HUMAN, TaskActorType.MODEL, TaskActorType.TRUSTED_WORKFLOW)) {
      TaskContract breaching =
          with(
              d ->
                  d.provenance =
                      new Provenance(
                          d.provenance.template(),
                          d.provenance.templateVersion(),
                          d.provenance.templateDigest(),
                          TaskActor.of(
                              type, "actor-" + type.name().toLowerCase(java.util.Locale.ROOT)),
                          switch (type) {
                            case MODEL -> CreationChannel.MODEL_DRAFT;
                            case TRUSTED_WORKFLOW -> CreationChannel.TRUSTED_WORKFLOW;
                            default -> CreationChannel.AUTHORIZED_HUMAN;
                          },
                          d.provenance.createdAt()));
      TaskContract wide = from(breaching, d -> d.environment = Environment.PRODUCTION);
      assertThat(TemplateBounds.violations(wide, TEMPLATE)).as(type.name()).contains("environment");
      assertThat(TemplateBounds.withinAutomation(wide, TEMPLATE)).as(type.name()).isFalse();
    }
  }
}
