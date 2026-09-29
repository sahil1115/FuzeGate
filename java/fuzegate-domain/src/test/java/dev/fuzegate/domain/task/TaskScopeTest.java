package dev.fuzegate.domain.task;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.ScopeMode;
import dev.fuzegate.contracts.model.SelectorField;
import dev.fuzegate.contracts.model.SelectorMembership;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.ResourceSelector;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The task contract's deterministic scope applies to support.read (Phase 3) exactly as it will to
 * write actions: same-tenant is not enough, another customer's ticket or order is outside scope.
 */
@Tag("AT-TASK-08")
@Tag("TINV-05")
class TaskScopeTest {

  private static final TaskContract CONTRACT = SampleContracts.taskContract();
  private static final RunContext RUN =
      new RunContext(
          SampleContracts.TENANT,
          SampleContracts.WORKLOAD,
          SampleContracts.RUN,
          SampleContracts.INITIATOR,
          Environment.SANDBOX);

  private static TaskContract withResources(List<ResourceScope> resources) {
    TaskContract c = CONTRACT;
    return new TaskContract(
        c.taskId(),
        c.contractVersion(),
        c.tenant(),
        c.initiatingPrincipal(),
        c.workloads(),
        c.lineage(),
        c.environment(),
        c.objective(),
        c.allowedOperations(),
        c.prohibitedOperations(),
        resources,
        c.destinations(),
        c.ceilings(),
        c.approvalObligations(),
        c.validity(),
        c.completionConditions(),
        c.provenance());
  }

  @Test
  void admitsOnlyTheContractsOwnTicketAndOrder() {
    assertThat(TaskScope.admitRead(CONTRACT, ResourceKind.TICKET, new ResourceId("ticket-A-7")))
        .hasValueSatisfying(
            t -> assertThat(t.allowedCustomers()).containsExactly(new ResourceId("cust-A")));
    assertThat(TaskScope.admitRead(CONTRACT, ResourceKind.ORDER, new ResourceId("order-A-1")))
        .isPresent();
    assertThat(TaskScope.admitRead(CONTRACT, ResourceKind.TICKET, new ResourceId("ticket-B-3")))
        .isEmpty();
    assertThat(TaskScope.admitRead(CONTRACT, ResourceKind.ORDER, new ResourceId("order-B-1")))
        .isEmpty();
    assertThat(TaskScope.admitRead(CONTRACT, ResourceKind.CUSTOMER, new ResourceId("cust-A")))
        .isEmpty();
    assertThat(TaskScope.admitRead(CONTRACT, ResourceKind.PAYMENT, new ResourceId("pay-A")))
        .isEmpty();
  }

  @Test
  void aContractWithoutACustomerScopeAdmitsNothing() {
    TaskContract noCustomer =
        withResources(List.of(ResourceScope.exact(ResourceKind.TICKET, "ticket-A-7")));
    assertThat(TaskScope.admitRead(noCustomer, ResourceKind.TICKET, new ResourceId("ticket-A-7")))
        .isEmpty();
  }

  @Test
  void customerSelectorsCannotWidenPastTheNamedCustomers() {
    ResourceScope ticketsOfB =
        new ResourceScope(
            ResourceKind.TICKET,
            ScopeMode.SELECTOR,
            Optional.empty(),
            Optional.of(
                new ResourceSelector(
                    SelectorField.CUSTOMER_ID,
                    List.of(new ResourceId("cust-B")),
                    SelectorMembership.BOUNDED_DYNAMIC,
                    10)));
    TaskContract contract =
        withResources(List.of(ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"), ticketsOfB));
    assertThat(TaskScope.admitRead(contract, ResourceKind.TICKET, new ResourceId("ticket-B-3")))
        .isEmpty();

    ResourceScope ticketsOfA =
        new ResourceScope(
            ResourceKind.TICKET,
            ScopeMode.SELECTOR,
            Optional.empty(),
            Optional.of(
                new ResourceSelector(
                    SelectorField.CUSTOMER_ID,
                    List.of(new ResourceId("cust-A")),
                    SelectorMembership.BOUNDED_DYNAMIC,
                    10)));
    TaskContract selectorA =
        withResources(List.of(ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"), ticketsOfA));
    assertThat(TaskScope.admitRead(selectorA, ResourceKind.TICKET, new ResourceId("ticket-A-9")))
        .hasValueSatisfying(
            t -> assertThat(t.allowedCustomers()).isEqualTo(Set.of(new ResourceId("cust-A"))));
  }

  @Test
  void operationMustBeAllowedAndNotProhibited() {
    assertThat(TaskScope.checkOperation(CONTRACT, Operation.SUPPORT_READ)).isEmpty();
    assertThat(TaskScope.checkOperation(CONTRACT, Operation.CUSTOMER_REPLY))
        .contains(TaskRejection.TASK_SCOPE_VIOLATION);
    assertThat(TaskScope.checkOperation(CONTRACT, Operation.MODEL_GENERATE))
        .contains(TaskRejection.TASK_SCOPE_VIOLATION);
  }

  @Test
  @Tag("AT-TASK-09")
  void theContractMustAuthorizeThisTenantUserWorkloadRunAndEnvironment() {
    assertThat(TaskScope.checkRun(CONTRACT, RUN)).isEmpty();
    assertThat(
            TaskScope.checkRun(
                CONTRACT,
                new RunContext(
                    new TenantId("tenant-globex"),
                    RUN.workload(),
                    RUN.run(),
                    RUN.principal(),
                    RUN.environment())))
        .contains(TaskRejection.TASK_NOT_ASSIGNED);
    assertThat(
            TaskScope.checkRun(
                CONTRACT,
                new RunContext(
                    RUN.tenant(),
                    new WorkloadId("wl-other"),
                    RUN.run(),
                    RUN.principal(),
                    RUN.environment())))
        .contains(TaskRejection.TASK_NOT_ASSIGNED);
    assertThat(
            TaskScope.checkRun(
                CONTRACT,
                new RunContext(
                    RUN.tenant(),
                    RUN.workload(),
                    new RunId("run-other"),
                    RUN.principal(),
                    RUN.environment())))
        .contains(TaskRejection.TASK_NOT_ASSIGNED);
    assertThat(
            TaskScope.checkRun(
                CONTRACT,
                new RunContext(
                    RUN.tenant(),
                    RUN.workload(),
                    RUN.run(),
                    new PrincipalId("user-other"),
                    RUN.environment())))
        .contains(TaskRejection.TASK_NOT_ASSIGNED);
    assertThat(
            TaskScope.checkRun(
                CONTRACT,
                new RunContext(
                    RUN.tenant(),
                    RUN.workload(),
                    RUN.run(),
                    RUN.principal(),
                    Environment.PRODUCTION)))
        .contains(TaskRejection.TASK_ENVIRONMENT_MISMATCH);
  }
}
