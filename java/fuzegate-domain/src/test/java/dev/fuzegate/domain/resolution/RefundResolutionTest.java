package dev.fuzegate.domain.resolution;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.ScopeMode;
import dev.fuzegate.contracts.model.SelectorField;
import dev.fuzegate.contracts.model.SelectorMembership;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.ResourceSelector;
import dev.fuzegate.contracts.task.TaskContract;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Trusted refund target resolution and task membership (TINV-03, TASK-03): an in-tenant resource is
 * still denied when it is not this task's exact customer, order, payment or environment; recipient
 * and destination come only from trusted records; mutable selectors are either an approved snapshot
 * or a bounded dynamic rule; and a changed target set or version voids the binding.
 */
@Tag("TINV-03")
@Tag("TASK-03")
@Tag("AT-TASK-02")
class RefundResolutionTest {

  static final TaskContract CONTRACT = SampleContracts.taskContract();
  static final RegisteredDestination PAYMENTS =
      new RegisteredDestination(
          new DestinationId("dest-synthetic-payments"),
          DestinationClass.PAYMENT_PROVIDER,
          Environment.SANDBOX);

  static RefundCreateArguments refund(String order, long minor) {
    return new RefundCreateArguments(
        new ResourceId(order), new Money(minor, "USD"), RefundReason.DAMAGED);
  }

  static OrderFacts facts(String order, String customer, String version) {
    return new OrderFacts(
        new TenantId("tenant-acme"),
        new ResourceId(order),
        new ResourceId(customer),
        new ResourceId("pay-" + order.substring("order-".length())),
        new ExternalRef("pi-card-A-0001"),
        new Money(4_999, "USD"),
        version);
  }

  static TaskContract withResources(TaskContract c, List<ResourceScope> resources) {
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

  static ResourceScope customerSelector(SelectorMembership membership, long max, String... ids) {
    return new ResourceScope(
        ResourceKind.ORDER,
        ScopeMode.SELECTOR,
        Optional.empty(),
        Optional.of(
            new ResourceSelector(
                SelectorField.CUSTOMER_ID,
                List.of(ids).stream().map(ResourceId::new).toList(),
                membership,
                max)));
  }

  static RefundScope admitted(TaskContract contract, RefundCreateArguments args) {
    Resolution<RefundScope> scope =
        RefundResolution.precheck(contract, Environment.SANDBOX, args, PAYMENTS);
    assertThat(scope).isInstanceOf(Resolution.Resolved.class);
    return ((Resolution.Resolved<RefundScope>) scope).value();
  }

  static Resolution<ResolvedRefund> resolve(
      TaskContract contract,
      RefundCreateArguments args,
      OrderFacts facts,
      Optional<MemberListing> dynamic,
      Optional<SelectorSnapshot> snapshot) {
    return RefundResolution.resolve(
        contract,
        admitted(contract, args),
        args,
        facts,
        PAYMENTS,
        (kind, customers, max) -> kind == ResourceKind.ORDER ? dynamic : Optional.empty(),
        snapshot.stream().toList());
  }

  static Resolution<ResolvedRefund> resolveWith(
      TaskContract contract,
      RefundCreateArguments args,
      OrderFacts facts,
      MembershipSource source,
      List<SelectorSnapshot> snapshots) {
    return RefundResolution.resolve(
        contract, admitted(contract, args), args, facts, PAYMENTS, source, snapshots);
  }

  static ResourceScope paymentSelector(
      SelectorField field, SelectorMembership membership, long max, String... ids) {
    return new ResourceScope(
        ResourceKind.PAYMENT,
        ScopeMode.SELECTOR,
        Optional.empty(),
        Optional.of(
            new ResourceSelector(
                field, List.of(ids).stream().map(ResourceId::new).toList(), membership, max)));
  }

  static MemberListing listing(boolean complete, String... ids) {
    return new MemberListing(List.of(ids).stream().map(ResourceId::new).toList(), complete);
  }

  static ResolvedRefund resolved(Resolution<ResolvedRefund> resolution) {
    assertThat(resolution).isInstanceOf(Resolution.Resolved.class);
    return ((Resolution.Resolved<ResolvedRefund>) resolution).value();
  }

  static <T> Resolution<T> rejected(ResolutionRejection reason) {
    return Resolution.rejected(reason);
  }

  @Test
  @Tag("TASK-03")
  void customerBsOrderUnderCustomerAsTaskIsDeniedBeforeTheProviderIsAsked() {
    // Company policy may allow a 10.00 refund; the task covers only customer A / order-A-1.
    assertThat(
            RefundResolution.precheck(
                CONTRACT, Environment.SANDBOX, refund("order-B-1", 1_000), PAYMENTS))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
  }

  @Test
  void aValidInTenantOrderOfTheSameCustomerIsStillOutsideTheTask() {
    // order-A-2 exists, is in tenant-acme and belongs to cust-A, but the task names only
    // order-A-1: same tenant and same customer are not enough.
    assertThat(
            RefundResolution.precheck(
                CONTRACT, Environment.SANDBOX, refund("order-A-2", 100), PAYMENTS))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
  }

  @Test
  void environmentOperationAndDestinationMustAllMatchTheTask() {
    assertThat(
            RefundResolution.precheck(
                CONTRACT, Environment.PRODUCTION, refund("order-A-1", 100), PAYMENTS))
        .isEqualTo(rejected(ResolutionRejection.TASK_ENVIRONMENT_MISMATCH));
    RegisteredDestination production =
        new RegisteredDestination(
            PAYMENTS.id(), DestinationClass.PAYMENT_PROVIDER, Environment.PRODUCTION);
    assertThat(
            RefundResolution.precheck(
                CONTRACT, Environment.SANDBOX, refund("order-A-1", 100), production))
        .isEqualTo(rejected(ResolutionRejection.DESTINATION_NOT_ALLOWED));
    RegisteredDestination channel =
        new RegisteredDestination(
            PAYMENTS.id(), DestinationClass.CUSTOMER_CHANNEL, Environment.SANDBOX);
    assertThat(
            RefundResolution.precheck(
                CONTRACT, Environment.SANDBOX, refund("order-A-1", 100), channel))
        .isEqualTo(rejected(ResolutionRejection.DESTINATION_NOT_ALLOWED));
    TaskContract noPaymentsDestination =
        new TaskContract(
            CONTRACT.taskId(),
            CONTRACT.contractVersion(),
            CONTRACT.tenant(),
            CONTRACT.initiatingPrincipal(),
            CONTRACT.workloads(),
            CONTRACT.lineage(),
            CONTRACT.environment(),
            CONTRACT.objective(),
            CONTRACT.allowedOperations(),
            CONTRACT.prohibitedOperations(),
            CONTRACT.resources(),
            new DestinationRules(List.of(DestinationClass.SUPPORT_SYSTEM), List.of()),
            CONTRACT.ceilings(),
            List.of(),
            CONTRACT.validity(),
            CONTRACT.completionConditions(),
            CONTRACT.provenance());
    assertThat(
            RefundResolution.precheck(
                noPaymentsDestination, Environment.SANDBOX, refund("order-A-1", 100), PAYMENTS))
        .isEqualTo(rejected(ResolutionRejection.DESTINATION_NOT_ALLOWED));
    TaskContract readOnly =
        new TaskContract(
            CONTRACT.taskId(),
            CONTRACT.contractVersion(),
            CONTRACT.tenant(),
            CONTRACT.initiatingPrincipal(),
            CONTRACT.workloads(),
            CONTRACT.lineage(),
            CONTRACT.environment(),
            CONTRACT.objective(),
            List.of(Operation.SUPPORT_READ),
            CONTRACT.prohibitedOperations(),
            CONTRACT.resources(),
            CONTRACT.destinations(),
            CONTRACT.ceilings(),
            List.of(),
            CONTRACT.validity(),
            CONTRACT.completionConditions(),
            CONTRACT.provenance());
    assertThat(
            RefundResolution.precheck(
                readOnly, Environment.SANDBOX, refund("order-A-1", 100), PAYMENTS))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
  }

  @Test
  void targetsRecipientAndDestinationComeFromTrustedRecordsOnly() {
    ResolvedRefund refund =
        resolved(
            resolve(
                CONTRACT,
                refund("order-A-1", 1_000),
                facts("order-A-1", "cust-A", "v3"),
                Optional.empty(),
                Optional.empty()));
    assertThat(refund.targets())
        .containsExactly(
            new ResourceRef(ResourceKind.CUSTOMER, new ResourceId("cust-A")),
            new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
            new ResourceRef(ResourceKind.PAYMENT, new ResourceId("pay-A-1")));
    assertThat(refund.snapshot().recipient()).isEqualTo(new ExternalRef("pi-card-A-0001"));
    assertThat(refund.destination()).isEqualTo(PAYMENTS.resolved());
    assertThat(refund.resourceVersions())
        .singleElement()
        .extracting(v -> v.version())
        .isEqualTo("v3");
    assertThat(refund.snapshot().basis()).isEqualTo(RefundScope.Basis.EXACT_ORDER);
  }

  @Test
  void anOrderListedInTheTaskButNowOwnedByAnotherCustomerIsDenied() {
    assertThat(
            resolve(
                CONTRACT,
                refund("order-A-1", 1_000),
                facts("order-A-1", "cust-B", "v4"),
                Optional.empty(),
                Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
  }

  @Test
  void answersAboutAnotherTenantOrAnAliasedOrderAreRefused() {
    OrderFacts other = facts("order-A-1", "cust-A", "v1");
    OrderFacts foreign =
        new OrderFacts(
            new TenantId("tenant-globex"),
            other.order(),
            other.customer(),
            other.payment(),
            other.recipient(),
            other.refundableRemaining(),
            other.version());
    assertThat(
            resolve(
                CONTRACT, refund("order-A-1", 100), foreign, Optional.empty(), Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.TARGET_MISMATCH));
    OrderFacts alias =
        new OrderFacts(
            other.tenant(),
            new ResourceId("ORDER-A-1"),
            other.customer(),
            other.payment(),
            other.recipient(),
            other.refundableRemaining(),
            other.version());
    assertThat(
            resolve(CONTRACT, refund("order-A-1", 100), alias, Optional.empty(), Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.TARGET_MISMATCH));
  }

  @Test
  void currencyAndRefundableRemainingArePreconditions() {
    RefundCreateArguments eur =
        new RefundCreateArguments(
            new ResourceId("order-A-1"), new Money(100, "EUR"), RefundReason.DAMAGED);
    assertThat(
            resolve(
                CONTRACT,
                eur,
                facts("order-A-1", "cust-A", "v1"),
                Optional.empty(),
                Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.CURRENCY_MISMATCH));
    assertThat(
            resolve(
                CONTRACT,
                refund("order-A-1", 5_000),
                facts("order-A-1", "cust-A", "v1"),
                Optional.empty(),
                Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.AMOUNT_EXCEEDS_REFUNDABLE));
  }

  @Test
  void aTaskThatNamesPaymentsAllowsOnlyThosePayments() {
    TaskContract paymentScoped =
        withResources(
            CONTRACT,
            List.of(
                ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
                ResourceScope.exact(ResourceKind.ORDER, "order-A-1"),
                ResourceScope.exact(ResourceKind.PAYMENT, "pay-A-9")));
    assertThat(
            resolve(
                paymentScoped,
                refund("order-A-1", 100),
                facts("order-A-1", "cust-A", "v1"),
                Optional.empty(),
                Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.PAYMENT_NOT_IN_SCOPE));
  }

  @Test
  void boundedDynamicSelectorsAreReResolvedAndCapped() {
    TaskContract dynamic =
        withResources(
            CONTRACT,
            List.of(
                ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
                customerSelector(SelectorMembership.BOUNDED_DYNAMIC, 3, "cust-A")));
    RefundCreateArguments args = refund("order-A-5", 100);
    OrderFacts facts = facts("order-A-5", "cust-A", "v1");
    List<ResourceId> three =
        List.of(
            new ResourceId("order-A-1"), new ResourceId("order-A-5"), new ResourceId("order-A-6"));
    assertThat(
            resolve(
                dynamic,
                args,
                facts,
                Optional.of(new MemberListing(three, true)),
                Optional.empty()))
        .isInstanceOf(Resolution.Resolved.class);
    // More members than the cap, or a truncated listing: over the bound, denied.
    assertThat(
            resolve(
                dynamic,
                args,
                facts,
                Optional.of(new MemberListing(three, false)),
                Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_BOUND_EXCEEDED));
    List<ResourceId> four =
        List.of(
            new ResourceId("order-A-1"),
            new ResourceId("order-A-5"),
            new ResourceId("order-A-6"),
            new ResourceId("order-A-7"));
    assertThat(
            resolve(
                dynamic, args, facts, Optional.of(new MemberListing(four, true)), Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_BOUND_EXCEEDED));
    // No authoritative listing: no membership.
    assertThat(resolve(dynamic, args, facts, Optional.empty(), Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.RESOLUTION_UNAVAILABLE));
    // The owner moved to another customer: out of the selector.
    assertThat(
            resolve(
                dynamic,
                args,
                facts("order-A-5", "cust-B", "v2"),
                Optional.of(new MemberListing(three, true)),
                Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
    // A selector on a customer the task does not name admits nothing.
    TaskContract otherCustomer =
        withResources(
            CONTRACT,
            List.of(
                ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
                customerSelector(SelectorMembership.BOUNDED_DYNAMIC, 3, "cust-B")));
    assertThat(RefundResolution.precheck(otherCustomer, Environment.SANDBOX, args, PAYMENTS))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
  }

  @Test
  void snapshotSelectorsNeedTheApprovedSnapshotOfThisContractVersion() {
    ResourceScope selectorScope = customerSelector(SelectorMembership.SNAPSHOT, 10, "cust-A");
    TaskContract snapshotTask =
        withResources(
            CONTRACT, List.of(ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"), selectorScope));
    ResourceSelector selector = selectorScope.selector().orElseThrow();
    RefundCreateArguments args = refund("order-A-5", 100);
    OrderFacts facts = facts("order-A-5", "cust-A", "v1");
    SelectorSnapshot approved =
        new SelectorSnapshot(
            snapshotTask.taskId(),
            snapshotTask.contractVersion(),
            snapshotTask.contractDigest(),
            ResourceKind.ORDER,
            selector,
            List.of(new ResourceId("order-A-1"), new ResourceId("order-A-5")),
            SampleContracts.T0);
    assertThat(resolve(snapshotTask, args, facts, Optional.empty(), Optional.of(approved)))
        .isInstanceOf(Resolution.Resolved.class);
    // No approved snapshot yet (activation is Phase 7): nothing is authorized.
    assertThat(resolve(snapshotTask, args, facts, Optional.empty(), Optional.empty()))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_MISSING));
    // An order added to the customer after approval is not a member of the snapshot.
    assertThat(
            resolve(
                snapshotTask,
                refund("order-A-6", 100),
                facts("order-A-6", "cust-A", "v1"),
                Optional.empty(),
                Optional.of(approved)))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_MISSING));
    // A snapshot approved for another contract version is stale and needs a new approval.
    SelectorSnapshot stale =
        new SelectorSnapshot(
            snapshotTask.taskId(),
            snapshotTask.contractVersion() + 1,
            snapshotTask.contractDigest(),
            ResourceKind.ORDER,
            selector,
            approved.members(),
            SampleContracts.T0);
    assertThat(resolve(snapshotTask, args, facts, Optional.empty(), Optional.of(stale)))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_STALE));
    assertThat(ResolutionRejection.SELECTOR_SNAPSHOT_STALE.requiresNewApproval()).isTrue();
    // Snapshot membership never outlives ownership: a member now owned by B is denied.
    assertThat(
            resolve(
                snapshotTask,
                args,
                facts("order-A-5", "cust-B", "v2"),
                Optional.empty(),
                Optional.of(approved)))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
  }

  @Test
  @Tag("AT-TASK-22")
  void boundedDynamicPaymentSelectorsNeedTheProvidersCappedPaymentListing() {
    ResourceScope payments =
        paymentSelector(
            SelectorField.CUSTOMER_ID, SelectorMembership.BOUNDED_DYNAMIC, 3, "cust-A", "cust-Z");
    TaskContract task =
        withResources(
            CONTRACT,
            List.of(
                ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
                ResourceScope.exact(ResourceKind.ORDER, "order-A-1"),
                payments));
    RefundCreateArguments args = refund("order-A-1", 100);
    OrderFacts facts = facts("order-A-1", "cust-A", "v1");
    List<String> asked = new java.util.concurrent.CopyOnWriteArrayList<>();
    java.util.function.Function<Optional<MemberListing>, MembershipSource> answering =
        answer ->
            (kind, customers, max) -> {
              asked.add(kind + " " + customers + " " + max);
              return kind == ResourceKind.PAYMENT ? answer : Optional.empty();
            };

    // The provider lists the owner's payments and the order's payment is one of them.
    assertThat(
            resolveWith(
                task,
                args,
                facts,
                answering.apply(Optional.of(listing(true, "pay-A-1", "pay-A-2"))),
                List.of()))
        .isInstanceOf(Resolution.Resolved.class);
    // Only the task's customers are listed (cust-Z is not named by the task), capped at 3.
    assertThat(asked).containsExactly("PAYMENT [cust-A] 3");
    // The owner matches the selector, but the payment is not in the authoritative listing:
    // a matching customer id is not proof of payment membership.
    assertThat(
            resolveWith(
                task,
                args,
                facts,
                answering.apply(Optional.of(listing(true, "pay-A-2", "pay-A-3"))),
                List.of()))
        .isEqualTo(rejected(ResolutionRejection.PAYMENT_NOT_IN_SCOPE));
    // Over the cap, or truncated: the selector authorizes nothing.
    assertThat(
            resolveWith(
                task,
                args,
                facts,
                answering.apply(
                    Optional.of(listing(true, "pay-A-1", "pay-A-2", "pay-A-3", "pay-A-4"))),
                List.of()))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_BOUND_EXCEEDED));
    assertThat(
            resolveWith(
                task,
                args,
                facts,
                answering.apply(Optional.of(listing(false, "pay-A-1"))),
                List.of()))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_BOUND_EXCEEDED));
    // No authoritative payment listing (an order listing does not count): no membership.
    assertThat(
            resolveWith(
                task,
                args,
                facts,
                (kind, customers, max) ->
                    Optional.of(listing(true, "order-A-1", "pay-A-1"))
                        .filter(l -> kind == ResourceKind.ORDER),
                List.of()))
        .isEqualTo(rejected(ResolutionRejection.RESOLUTION_UNAVAILABLE));
    assertThat(resolveWith(task, args, facts, MembershipSource.NONE, List.of()))
        .isEqualTo(rejected(ResolutionRejection.RESOLUTION_UNAVAILABLE));
    // A payment selector on another customer admits nothing, even with a listing.
    TaskContract otherCustomer =
        withResources(
            CONTRACT,
            List.of(
                ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
                ResourceScope.exact(ResourceKind.ORDER, "order-A-1"),
                paymentSelector(
                    SelectorField.CUSTOMER_ID, SelectorMembership.BOUNDED_DYNAMIC, 3, "cust-B")));
    assertThat(
            resolveWith(
                otherCustomer,
                args,
                facts,
                answering.apply(Optional.of(listing(true, "pay-A-1"))),
                List.of()))
        .isEqualTo(rejected(ResolutionRejection.PAYMENT_NOT_IN_SCOPE));
  }

  @Test
  @Tag("AT-TASK-22")
  void snapshotPaymentSelectorsNeedTheApprovedPaymentSnapshotOfThisContractVersion() {
    ResourceScope payments =
        paymentSelector(SelectorField.CUSTOMER_ID, SelectorMembership.SNAPSHOT, 2, "cust-A");
    TaskContract task =
        withResources(
            CONTRACT,
            List.of(
                ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
                ResourceScope.exact(ResourceKind.ORDER, "order-A-1"),
                payments));
    ResourceSelector selector = payments.selector().orElseThrow();
    RefundCreateArguments args = refund("order-A-1", 100);
    OrderFacts facts = facts("order-A-1", "cust-A", "v1");
    java.util.function.BiFunction<ResourceKind, List<String>, SelectorSnapshot> snapshot =
        (kind, members) ->
            new SelectorSnapshot(
                task.taskId(),
                task.contractVersion(),
                task.contractDigest(),
                kind,
                selector,
                members.stream().map(ResourceId::new).toList(),
                SampleContracts.T0);
    // A dynamic listing never substitutes for the approved snapshot.
    MembershipSource listsEverything =
        (kind, customers, max) -> Optional.of(listing(true, "pay-A-1"));

    // No approved snapshot (activation is Phase 7): nothing is authorized.
    assertThat(resolveWith(task, args, facts, listsEverything, List.of()))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_MISSING));
    // An ORDER snapshot of the same selector is not a payment snapshot, whatever it lists.
    assertThat(
            resolveWith(
                task,
                args,
                facts,
                listsEverything,
                List.of(snapshot.apply(ResourceKind.ORDER, List.of("pay-A-1", "order-A-1")))))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_MISSING));
    // The approved payment snapshot admits exactly its members.
    assertThat(
            resolveWith(
                task,
                args,
                facts,
                MembershipSource.NONE,
                List.of(snapshot.apply(ResourceKind.PAYMENT, List.of("pay-A-1", "pay-A-2")))))
        .isInstanceOf(Resolution.Resolved.class);
    assertThat(
            resolveWith(
                task,
                args,
                facts,
                listsEverything,
                List.of(snapshot.apply(ResourceKind.PAYMENT, List.of("pay-A-2")))))
        .isEqualTo(rejected(ResolutionRejection.PAYMENT_NOT_IN_SCOPE));
    // A snapshot approved for another contract version is stale.
    SelectorSnapshot stale =
        new SelectorSnapshot(
            task.taskId(),
            task.contractVersion() + 1,
            task.contractDigest(),
            ResourceKind.PAYMENT,
            selector,
            List.of(new ResourceId("pay-A-1")),
            SampleContracts.T0);
    assertThat(resolveWith(task, args, facts, MembershipSource.NONE, List.of(stale)))
        .isEqualTo(rejected(ResolutionRejection.SELECTOR_SNAPSHOT_STALE));
    // The snapshot itself cannot exceed the selector's max_members.
    assertThatThrownBy(
            () -> snapshot.apply(ResourceKind.PAYMENT, List.of("pay-A-1", "pay-A-2", "pay-A-3")))
        .isInstanceOf(ContractViolation.class);
  }

  @Test
  void paymentSelectorsThatCannotBeResolvedAgainstAPaymentAdmitNothing() {
    // An ORDER_ID selector over payments names orders, not payments: it cannot prove that the
    // refund's payment is a member and is denied (not approximated).
    TaskContract byOrder =
        withResources(
            CONTRACT,
            List.of(
                ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
                ResourceScope.exact(ResourceKind.ORDER, "order-A-1"),
                paymentSelector(
                    SelectorField.ORDER_ID, SelectorMembership.BOUNDED_DYNAMIC, 5, "order-A-1")));
    assertThat(
            resolveWith(
                byOrder,
                refund("order-A-1", 100),
                facts("order-A-1", "cust-A", "v1"),
                (kind, customers, max) -> Optional.of(listing(true, "pay-A-1")),
                List.of()))
        .isEqualTo(rejected(ResolutionRejection.PAYMENT_NOT_IN_SCOPE));
    // An EXACT payment scope next to an unresolvable selector still admits its payment.
    TaskContract exactToo =
        withResources(
            CONTRACT,
            List.of(
                ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
                ResourceScope.exact(ResourceKind.ORDER, "order-A-1"),
                paymentSelector(
                    SelectorField.CUSTOMER_ID, SelectorMembership.SNAPSHOT, 5, "cust-A"),
                ResourceScope.exact(ResourceKind.PAYMENT, "pay-A-1")));
    assertThat(
            resolveWith(
                exactToo,
                refund("order-A-1", 100),
                facts("order-A-1", "cust-A", "v1"),
                MembershipSource.NONE,
                List.of()))
        .isInstanceOf(Resolution.Resolved.class);
  }

  @Test
  void revalidationBeforeEffectDetectsChangedTargetsAndStaleVersions() {
    RefundCreateArguments args = refund("order-A-1", 1_000);
    ResolvedRefund bound =
        resolved(
            resolve(
                CONTRACT,
                args,
                facts("order-A-1", "cust-A", "v3"),
                Optional.empty(),
                Optional.empty()));
    TargetSnapshot snapshot = bound.snapshot();
    // Unchanged: still valid.
    assertThat(
            RefundResolution.revalidate(
                snapshot,
                resolve(
                    CONTRACT,
                    args,
                    facts("order-A-1", "cust-A", "v3"),
                    Optional.empty(),
                    Optional.empty())))
        .isEmpty();
    // Same targets, new version: the binding is stale.
    assertThat(
            RefundResolution.revalidate(
                snapshot,
                resolve(
                    CONTRACT,
                    args,
                    facts("order-A-1", "cust-A", "v4"),
                    Optional.empty(),
                    Optional.empty())))
        .contains(ResolutionRejection.RESOURCE_VERSION_CHANGED);
    // A different recipient for the same order: a new approval is required.
    OrderFacts rerouted =
        new OrderFacts(
            new TenantId("tenant-acme"),
            new ResourceId("order-A-1"),
            new ResourceId("cust-A"),
            new ResourceId("pay-A-1"),
            new ExternalRef("pi-card-X-9999"),
            new Money(4_999, "USD"),
            "v3");
    Optional<ResolutionRejection> recipientChanged =
        RefundResolution.revalidate(
            snapshot, resolve(CONTRACT, args, rerouted, Optional.empty(), Optional.empty()));
    assertThat(recipientChanged).contains(ResolutionRejection.TARGET_SET_CHANGED);
    assertThat(recipientChanged.get().requiresNewApproval()).isTrue();
    // The owner changed: the fresh resolution itself fails, and that failure wins.
    assertThat(
            RefundResolution.revalidate(
                snapshot,
                resolve(
                    CONTRACT,
                    args,
                    facts("order-A-1", "cust-B", "v4"),
                    Optional.empty(),
                    Optional.empty())))
        .contains(ResolutionRejection.TASK_SCOPE_VIOLATION);
    // Digests: the target-set digest ignores the version, the full digest does not.
    TargetSnapshot newer =
        resolved(
                resolve(
                    CONTRACT,
                    args,
                    facts("order-A-1", "cust-A", "v4"),
                    Optional.empty(),
                    Optional.empty()))
            .snapshot();
    assertThat(newer.targetSetDigest()).isEqualTo(snapshot.targetSetDigest());
    assertThat(newer.digest()).isNotEqualTo(snapshot.digest());
  }

  @Test
  @Tag("AT-TASK-09")
  void outOfScopeAndNonexistentTargetsLookTheSameToTheAgent() {
    Set<String> codes =
        Stream.of(
                ResolutionRejection.TASK_SCOPE_VIOLATION,
                ResolutionRejection.TARGET_NOT_FOUND,
                ResolutionRejection.TARGET_MISMATCH,
                ResolutionRejection.PAYMENT_NOT_IN_SCOPE,
                ResolutionRejection.SELECTOR_SNAPSHOT_MISSING)
            .map(ResolutionRejection::agentFacingCode)
            .collect(Collectors.toSet());
    assertThat(codes).containsExactly("TASK_SCOPE_VIOLATION");
  }

  @Test
  @Tag("AT-TASK-22")
  void unboundedSelectorsCannotBeExpressed() {
    assertThatThrownBy(() -> new ResourceId("*")).isInstanceOf(ContractViolation.class);
    assertThatThrownBy(
            () ->
                new ResourceSelector(
                    SelectorField.CUSTOMER_ID, List.of(), SelectorMembership.BOUNDED_DYNAMIC, 10))
        .isInstanceOf(ContractViolation.class);
    assertThatThrownBy(
            () ->
                new ResourceSelector(
                    SelectorField.CUSTOMER_ID,
                    List.of(new ResourceId("cust-A")),
                    SelectorMembership.BOUNDED_DYNAMIC,
                    1_001))
        .isInstanceOf(ContractViolation.class);
    // A task with no customer at all admits no refund, whatever its order selectors say.
    TaskContract noCustomer =
        withResources(CONTRACT, List.of(ResourceScope.exact(ResourceKind.ORDER, "order-A-1")));
    assertThat(
            RefundResolution.precheck(
                noCustomer, Environment.SANDBOX, refund("order-A-1", 100), PAYMENTS))
        .isEqualTo(rejected(ResolutionRejection.TASK_SCOPE_VIOLATION));
  }
}
