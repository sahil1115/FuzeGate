package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.TaskTerms.Provenance;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import dev.fuzegate.contracts.task.WorkloadBinding;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * TEST-ONLY: a reviewed refund template and contracts derived from it (real provenance digest).
 * Shared with the control and e2e tests through the domain test-jar.
 */
public final class TaskFixture {

  public static final TenantId TENANT = new TenantId("tenant-acme");
  public static final PrincipalId INITIATOR = new PrincipalId("user-support-lead-01");
  public static final WorkloadId WORKLOAD = new WorkloadId("wl-support-agent");
  public static final ApprovalObligation PRIVILEGED_REFUNDS =
      new ApprovalObligation(
          Operation.REFUND_CREATE,
          ObligationType.EXACT_ACTION_APPROVAL,
          ApprovalTier.PRIVILEGED,
          Optional.empty());

  private TaskFixture() {}

  public static Money usd(long minor) {
    return new Money(minor, "USD");
  }

  public static TaskCeilings ceilings(long totalMinor, long singleMinor, long effects) {
    return new TaskCeilings(
        Optional.of(usd(totalMinor)),
        Optional.of(usd(singleMinor)),
        effects,
        10,
        effects,
        effects,
        2,
        86_400);
  }

  /** A reviewed template for refunds and reads in SANDBOX; automation up to 50.00 total. */
  public static TaskTemplate template(TenantId tenant) {
    return new TaskTemplate(
        tenant,
        new TemplateId("tmpl-support-refund"),
        3,
        List.of(Environment.SANDBOX, Environment.STAGING),
        List.of(Operation.REFUND_CREATE, Operation.SUPPORT_READ),
        List.of(
            ResourceKind.CUSTOMER, ResourceKind.ORDER, ResourceKind.PAYMENT, ResourceKind.TICKET),
        8,
        ceilings(20_000, 10_000, 5),
        7L * 24 * 3600,
        List.of(PRIVILEGED_REFUNDS),
        new TaskTemplate.Automation(
            true,
            List.of(Operation.REFUND_CREATE, Operation.SUPPORT_READ),
            List.of(Environment.SANDBOX),
            ceilings(5_000, 5_000, 2),
            2L * 24 * 3600,
            4));
  }

  /** A contract of the template (version, operations, orders and ceilings settable). */
  public static TaskContract contract(
      TaskTemplate template,
      TaskId task,
      long version,
      TenantId tenant,
      List<String> orders,
      TaskCeilings ceilings,
      Instant from,
      long validitySeconds,
      TaskActor author) {
    return contract(
        template, task, version, tenant, orders, ceilings, from, validitySeconds, author, "cust-A");
  }

  /** The same, for orders of {@code customer}. */
  public static TaskContract contract(
      TaskTemplate template,
      TaskId task,
      long version,
      TenantId tenant,
      List<String> orders,
      TaskCeilings ceilings,
      Instant from,
      long validitySeconds,
      TaskActor author,
      String customer) {
    List<ResourceScope> resources =
        new ArrayList<>(
            orders.stream().map(o -> ResourceScope.exact(ResourceKind.ORDER, o)).toList());
    resources.add(ResourceScope.exact(ResourceKind.CUSTOMER, customer));
    return new TaskContract(
        task,
        version,
        tenant,
        INITIATOR,
        List.of(new WorkloadBinding(WORKLOAD, Optional.<RunId>empty())),
        new TaskLineage(Optional.empty(), task),
        Environment.SANDBOX,
        "Refund customer A for the damaged items.",
        List.of(Operation.REFUND_CREATE, Operation.SUPPORT_READ),
        List.of(),
        resources,
        new DestinationRules(
            List.of(DestinationClass.PAYMENT_PROVIDER, DestinationClass.SUPPORT_SYSTEM),
            List.of(
                new DestinationRules.DataClassRule(
                    DataClass.CUSTOMER_PII, List.of(DestinationClass.SUPPORT_SYSTEM)),
                new DestinationRules.DataClassRule(
                    DataClass.SUPPORT_CONTENT, List.of(DestinationClass.SUPPORT_SYSTEM)))),
        ceilings,
        List.of(PRIVILEGED_REFUNDS),
        new ValidityWindow(from, from.plusSeconds(validitySeconds)),
        List.of(
            new CompletionCondition(CompletionConditionType.HUMAN_CONFIRMATION, Optional.empty())),
        new Provenance(
            template.id(),
            template.version(),
            template.digest(),
            author,
            author.type() == TaskActorType.TRUSTED_WORKFLOW
                ? CreationChannel.TRUSTED_WORKFLOW
                : author.type() == TaskActorType.MODEL
                    ? CreationChannel.MODEL_DRAFT
                    : CreationChannel.AUTHORIZED_HUMAN,
            from));
  }

  public static TaskContract contract(TaskTemplate template, List<String> orders, TaskCeilings c) {
    Instant from = Instant.parse("2026-09-25T00:00:00.000Z");
    return contract(
        template,
        new TaskId("task-fixture-0001"),
        1,
        template.tenant(),
        orders,
        c,
        from,
        86_400,
        TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, "user-author-01"));
  }
}
