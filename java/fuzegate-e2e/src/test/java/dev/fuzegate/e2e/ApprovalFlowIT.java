package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.control.approval.GrantIssuer;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.human.MfaAssurance;
import dev.fuzegate.control.human.VerifiedHuman;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.AuthorityInvalidation;
import dev.fuzegate.control.task.TaskAdministration;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.approval.ApprovalRequirement;
import dev.fuzegate.domain.approval.ApprovalRules.Decision;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.domain.approval.DecisionFacts;
import dev.fuzegate.domain.resolution.Resolution;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.e2e.RefundWorker.Attempt;
import dev.fuzegate.e2e.RefundWorker.Prepared;
import dev.fuzegate.e2e.RefundWorker.Stage;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.testing.DbRole;
import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyPair;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 7 at component level with the real synthetic provider, real Cedar processes and real
 * PostgreSQL: the trusted preview comes from the provider's authoritative state, the grant binds
 * the provider's resource version and the policy/risk revision, an approval can never turn a task
 * denial into an effect, and a new task version voids unexecuted authority while budgets, the
 * provider's records and UNKNOWN holds stay exactly as they were. Sensitive public dispatch stays
 * disabled: no route of any service is involved.
 */
@Tag("INV-06")
class ApprovalFlowIT {

  private static final ExecutorId EXECUTOR = new ExecutorId("executor-refunds-01");
  private static final String ISSUER = "https://idp.test";
  private static final String ALICE = "user-alice";
  // Its own synthetic customer, so these scenarios never change customer A's order count, which
  // other suites' bounded selectors depend on.
  private static final String CUSTOMER = "cust-p7";

  private final List<PolicyRuntime> runtimes = new ArrayList<>();
  private final List<ProviderProxy> proxies = new ArrayList<>();
  private final KeyPair keys = GrantSigning.generate();
  private final GrantKeys.Trust trust =
      new GrantKeys.Trust(Map.of("grant-e2e-k1", keys.getPublic()));

  @AfterEach
  void close() throws IOException {
    runtimes.forEach(PolicyRuntime::close);
    for (ProviderProxy proxy : proxies) {
      proxy.close();
    }
  }

  // ------------------------------------------------------------------------------ fixtures

  private static final TaskTemplate TEMPLATE = TaskFixture.template(new TenantId(B2World.TENANT));

  /** Registry records the control plane needs in the scenario database (administrator stand-in). */
  private static void registry(B2World world) throws SQLException {
    String tenant = B2World.TENANT;
    for (String principal : List.of(TaskFixture.INITIATOR.value(), ALICE)) {
      world.owner(
          "insert into fuzegate.principals (tenant_id, principal_id, status)"
              + " values (?, ?, 'ACTIVE') on conflict do nothing",
          tenant,
          principal);
      for (String op : List.of("refund.create", "support.read")) {
        world.owner(
            "insert into fuzegate.principal_operation_grants (tenant_id, principal_id,"
                + " operation) values (?, ?, ?) on conflict do nothing",
            tenant,
            principal,
            op);
      }
    }
    world.owner(
        "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
            + " values (?, 'sub-alice', ?, ?, 'ACTIVE')",
        ISSUER,
        tenant,
        ALICE);
    for (String[] role :
        new String[][] {{"ACTION_APPROVER", "refund.create"}, {"TASK_CHANGE_REVIEWER", "-"}}) {
      world.owner(
          "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
              + " values (?, ?, ?, ?)",
          tenant,
          ALICE,
          role[0],
          role[1]);
    }
    world.owner(
        "insert into fuzegate.workloads (workload_id, tenant_id, status)"
            + " values ('wl-support-agent', ?, 'ACTIVE') on conflict do nothing",
        tenant);
    for (String op : List.of("refund.create", "support.read")) {
      world.owner(
          "insert into fuzegate.workload_operation_grants (tenant_id, workload_id, operation)"
              + " values (?, 'wl-support-agent', ?) on conflict do nothing",
          tenant,
          op);
    }
    world.owner(
        "insert into fuzegate.task_templates (tenant_id, template_id, template_version,"
            + " template_digest, status, canonical_body, reviewed_by)"
            + " values (?, ?, ?, ?, 'REVIEWED', ?, 'user-template-reviewer')",
        tenant,
        TEMPLATE.id().value(),
        TEMPLATE.version(),
        TEMPLATE.digest().value(),
        CanonicalJson.bytes(TEMPLATE.toJson()));
  }

  /** An ACTIVE task of the reviewed template over {@code orders} (generation 2). */
  private static TaskContract task(B2World world, List<String> orders) throws SQLException {
    TaskId id = new TaskId("task-p7-" + UUID.randomUUID());
    TaskContract contract =
        TaskFixture.contract(
            TEMPLATE,
            id,
            1,
            new TenantId(B2World.TENANT),
            orders,
            TaskFixture.ceilings(20_000, 10_000, 5),
            Instant.now().minusSeconds(3_600).truncatedTo(ChronoUnit.MILLIS),
            86_400 * 2L,
            TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, "user-author-01"),
            CUSTOMER);
    world.owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 1, ?, ?, ?, 'SANDBOX', ?)",
        id.value(),
        B2World.TENANT,
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(contract.toJson()));
    world.owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        B2World.TENANT,
        id.value());
    event(world, id, null, "DRAFT", 1);
    world.owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    event(world, id, "DRAFT", "ACTIVE", 2);
    return contract;
  }

  /** A recorded lifecycle event (trusted provisioning); the ledger dates the task from it. */
  private static void event(B2World world, TaskId task, String from, String to, long generation)
      throws SQLException {
    world.owner(
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, 1, ?, ?, ?, ?, 'TRUSTED_WORKFLOW', 'wf-p7', 'P7_FIXTURE',"
            + " now() - interval '1 minute', '\\x7b7d'::bytea)",
        "evt-" + UUID.randomUUID(),
        B2World.TENANT,
        task.value(),
        from,
        to,
        generation - 1,
        generation);
  }

  private RefundWorker worker(B2World world, Path bundles) {
    PolicyRuntime runtime = world.policyRuntime(bundles);
    runtimes.add(runtime);
    assertThat(runtime.ready()).isTrue();
    return new RefundWorker(
        "worker-p7", world, world.dataSource(DbRole.BROKER), runtime.decisions());
  }

  private ApprovalService approvals(B2World world) {
    return new ApprovalService(
        new Transactions(world.dataSource(DbRole.CONTROL)),
        new GrantIssuer(
            new GrantKeys.Signer("grant-e2e-k1", keys.getPrivate()), Duration.ofMinutes(5)),
        new ApprovalService.Settings(Duration.ofMinutes(15), 100, 100));
  }

  private static HumanPrincipal alice() {
    return new HumanPrincipal(
        new TenantId(B2World.TENANT),
        new PrincipalId(ALICE),
        new VerifiedHuman(
            ISSUER,
            "sub-alice",
            Instant.now().minusSeconds(10),
            MfaAssurance.DEVELOPMENT_SIMULATED,
            Instant.now().plusSeconds(300)));
  }

  private static DecisionFacts facts(PolicyDecision decision, long riskRevision) {
    return new DecisionFacts(
        decision.outcome(),
        decision.reason().name(),
        decision.obligations(),
        decision.policy().orElseThrow(),
        List.copyOf(decision.determiningPolicies()),
        "NONE",
        riskRevision);
  }

  /** The envelope the broker (Phase 10) binds: current resolution, policy, risk, generation. */
  private static ApprovalEnvelope envelope(
      ResolvedAction action,
      ResolvedRefund resolved,
      PolicyRef policy,
      long risk,
      long generation) {
    ApprovalRequirement requirement =
        ApprovalRequirement.of(List.of(ApprovalFixture.PRIVILEGED), action.effect()).orElseThrow();
    return new ApprovalEnvelope(
        action.actionId(),
        action.actionDigest(),
        action.identity(),
        action.task(),
        new MutableStateBinding(resolved.resourceVersions(), policy, risk, 0, generation),
        new EffectCeiling(
            action.effect().maxAmount(),
            action.effect().maxRecords(),
            action.effect().maxRecipients()),
        EXECUTOR,
        requirement.tier());
  }

  private static SignedGrant grant(B2World world, String approvalId) throws SQLException {
    Map<String, Object> row =
        world
            .query(
                "select canonical_body, signing_key_id, signature from fuzegate.approval_grants"
                    + " where approval_id = ?",
                approvalId)
            .get(0);
    return new SignedGrant(
        Contracts.parseTrusted(
            (byte[]) row.get("canonical_body"), ApprovalGrant.SCHEMA, ApprovalGrant::fromFields),
        (String) row.get("signing_key_id"),
        (String) row.get("signature"));
  }

  // ------------------------------------------------------------------------------ scenarios

  /**
   * AT-APPR-01/02 with the real provider: the preview shows the provider's refundable amount and
   * order version; the grant verifies against a fresh re-resolution; after the provider's state
   * changes (another refund on the order), or the policy or risk revision moves, the rebuilt
   * envelope no longer matches and the grant is void.
   */
  @Test
  @Tag("AT-APPR-01")
  @Tag("AT-APPR-02")
  @Tag("ADV-05")
  @Tag("FS-09")
  void thePreviewComesFromTheProviderAndAnyProviderPolicyOrRiskChangeVoidsTheGrant()
      throws Exception {
    B2World world = new B2World("p7_preview", B2World.onlyBinding(Map.of()));
    registry(world);
    RefundWorker w = worker(world, world.baselineBundles());
    List<String> orders = world.orders(1, 9_000, CUSTOMER);
    TaskContract task = task(world, orders);
    Prepared pending = w.awaitingApproval(task, "run-p7-1", orders.get(0), 4_500, 2);
    assertThat(pending.stopped()).isEmpty();
    PolicyDecision decision = pending.decision().orElseThrow();
    assertThat(decision.outcome()).isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
    PolicyRef policy = decision.policy().orElseThrow();
    ApprovalEnvelope bound = envelope(pending.action(), pending.resolved(), policy, 0, 2);
    ApprovalService approvals = approvals(world);
    String id =
        approvals
            .open(
                new ApprovalService.OpenRequest(
                    bound,
                    pending.action(),
                    pending.resolved(),
                    facts(decision, 0),
                    Optional.of("routine, harmless")))
            .approvalId();
    String view = CanonicalJson.string(approvals.view(alice(), id).json());
    assertThat(view)
        .contains("\"display\":\"90.00 USD\"")
        .contains("\"display\":\"45.00 USD\"")
        .contains("\"version\":\"" + pending.resolved().snapshot().orderVersion() + "\"")
        .contains("\"reference\":\"" + pending.resolved().snapshot().recipient().value() + "\"");
    Digest reviewed =
        new Digest(
            ((JsonString)
                    approvals.view(alice(), id).json().get("trusted_preview_digest").orElseThrow())
                .value());
    approvals.decide(
        alice(),
        id,
        Decision.APPROVE,
        reviewed,
        Map.of(ConfirmationField.TARGET, orders.get(0), ConfirmationField.AMOUNT, "45.00 USD"));
    SignedGrant signed = grant(world, id);
    GrantVerifier verifier = new GrantVerifier(trust, Duration.ofSeconds(5));

    // Step 9: re-resolve against the provider; nothing changed, so the grant binds.
    ResolvedRefund fresh = resolve(w, task, orders.get(0), 4_500);
    assertThat(
            verifier
                .verify(
                    signed,
                    envelope(pending.action(), fresh, policy, 0, 2),
                    EXECUTOR,
                    Instant.now())
                .valid())
        .isTrue();

    // The policy or risk revision moves: void.
    assertThat(
            verifier
                .verify(
                    signed,
                    envelope(
                        pending.action(),
                        fresh,
                        new PolicyRef(policy.bundleDigest(), policy.revision() + 1),
                        0,
                        2),
                    EXECUTOR,
                    Instant.now())
                .changedFields())
        .containsExactly("state.policy");
    assertThat(
            verifier
                .verify(
                    signed,
                    envelope(pending.action(), fresh, policy, 1, 2),
                    EXECUTOR,
                    Instant.now())
                .changedFields())
        .containsExactly("state.risk_revision");

    // The provider's order changes (another refund on it): the version moves, the grant is void.
    Attempt other = w.attempt(task, "run-p7-2", orders.get(0), 1_000, "idem-" + UUID.randomUUID());
    assertThat(other.stage()).isEqualTo(Stage.SUCCEEDED);
    ResolvedRefund changed = resolve(w, task, orders.get(0), 4_500);
    assertThat(changed.snapshot().orderVersion())
        .isNotEqualTo(pending.resolved().snapshot().orderVersion());
    GrantVerifier.Result stale =
        verifier.verify(
            signed, envelope(pending.action(), changed, policy, 0, 2), EXECUTOR, Instant.now());
    assertThat(stale.rejection()).contains(GrantVerifier.Rejection.BINDING_MISMATCH);
    assertThat(stale.changedFields()).containsExactly("state.resource_versions");
    // Approving did not move the action or dispatch anything: the provider has only the other
    // refund.
    assertThat(w.currentState(pending.actionId())).isEqualTo("AWAITING_APPROVAL");
    assertThat(world.providerRefunds(orders)).hasSize(1);
    world.evidence(
        "preview-and-binding",
        Map.of(
            "approval_id", id,
            "grant_id", signed.grant().id().value(),
            "bound_order_version", pending.resolved().snapshot().orderVersion(),
            "provider_order_version_after_other_refund", changed.snapshot().orderVersion(),
            "changed_fields", stale.changedFields(),
            "provider_refunds", world.providerRefunds(orders).size()));
  }

  private static ResolvedRefund resolve(
      RefundWorker w, TaskContract task, String order, long minor) {
    Resolution<ResolvedRefund> r =
        w.resolver.resolve(task, Environment.SANDBOX, RefundWorker.refund(order, minor), List.of());
    return ((Resolution.Resolved<ResolvedRefund>) r).value();
  }

  /**
   * AT-TASK-19 / TASK-03 (approval part): a refund for customer B under customer A's task is a hard
   * task denial from the real decision point; it can never be opened for approval, so no human can
   * approve it, and the provider records nothing for B.
   */
  @Test
  @Tag("AT-TASK-19")
  @Tag("TASK-03")
  @Tag("AT-APPR-08")
  void anApprovalCanNeverBypassATaskScopeDenial() throws Exception {
    B2World world = new B2World("p7_task03", B2World.onlyBinding(Map.of()));
    registry(world);
    RefundWorker w = worker(world, world.baselineBundles());
    List<String> orders = world.orders(1, 5_000, CUSTOMER);
    TaskContract task = task(world, orders);
    long refundsForB = world.providerRefunds(List.of("order-B-1")).size();
    long accessesForB = world.providerLog("order-B-1").size();
    Prepared refused = w.awaitingApproval(task, "run-p7-b", "order-B-1", 1_000, 2);
    assertThat(refused.stopped()).isPresent();
    assertThat(refused.stopped().get().stage()).isEqualTo(Stage.RESOLUTION_DENIED);
    // Even a decision the caller claims for B is a denial from the decision point, and a denial
    // cannot be opened for approval.
    ApprovalFixture b = new ApprovalFixture();
    b.task = task;
    b.order = "order-B-1";
    b.customer = "cust-B";
    b.actionId = "act-" + UUID.randomUUID();
    ApprovalFixture.Refund forB = b.build();
    DecisionFacts denial =
        new DecisionFacts(
            DecisionOutcome.DENY,
            "TASK_SCOPE_VIOLATION",
            List.of(),
            forB.decision().policy(),
            List.of(),
            "NONE",
            0);
    ApprovalRejection rejection = null;
    try {
      approvals(world)
          .open(
              new ApprovalService.OpenRequest(
                  forB.envelope(), forB.action(), forB.refund(), denial, Optional.empty()));
    } catch (ControlRejectedException e) {
      rejection = e.rejection();
    }
    assertThat(rejection).isEqualTo(ApprovalRejection.HARD_DENIED);
    assertThat(world.single("select count(*) from fuzegate.approval_requests")).isZero();
    assertThat(world.providerRefunds(List.of("order-B-1"))).hasSize((int) refundsForB);
    assertThat(world.providerLog("order-B-1")).hasSize((int) accessesForB);
  }

  /**
   * AT-TASK-25 / TINV-08 / TINV-11 with the real ledger and provider: a narrowing amendment voids
   * the pending approval, while the UNKNOWN hold of an earlier in-flight refund stays held, budget
   * accounts are unchanged and the provider's own record of that refund is untouched.
   */
  @Test
  @Tag("AT-TASK-25")
  @Tag("TINV-08")
  @Tag("TINV-11")
  void aNewVersionVoidsPendingApprovalsButKeepsBudgetsProviderRecordsAndUnknownHolds()
      throws Exception {
    B2World world = new B2World("p7_amend", B2World.onlyBinding(Map.of()));
    registry(world);
    Path bundles = world.baselineBundles();
    RefundWorker plain = worker(world, bundles);
    ProviderProxy proxy = new ProviderProxy(world.p.provider.baseUrl());
    proxies.add(proxy);
    PolicyRuntime runtime = world.policyRuntime(bundles);
    runtimes.add(runtime);
    RefundWorker proxied =
        new RefundWorker(
            "worker-p7-proxied",
            world,
            world.dataSource(DbRole.BROKER),
            world.dataSource(DbRole.BROKER),
            runtime.decisions(),
            proxy.baseUrl(),
            HostResolver.SYSTEM);
    List<String> orders = world.orders(3, 5_000, CUSTOMER);
    TaskContract task = task(world, orders);

    // An earlier refund whose reply was lost: the provider made it, FuzeGate holds it UNKNOWN.
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    Attempt unknown =
        proxied.attempt(task, "run-p7-u", orders.get(0), 2_000, "idem-" + UUID.randomUUID());
    assertThat(unknown.stage()).isEqualTo(Stage.UNKNOWN);
    long reservedBefore = world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount");
    List<Map<String, Object>> accountsBefore =
        world.query(
            "select account_id, limit_amount, reserved_amount, consumed_amount"
                + " from fuzegate.budget_accounts order by account_id");

    // A refund awaiting approval under the current version.
    Prepared pending = plain.awaitingApproval(task, "run-p7-a", orders.get(1), 3_000, 2);
    PolicyDecision decision = pending.decision().orElseThrow();
    ApprovalService approvals = approvals(world);
    String id =
        approvals
            .open(
                new ApprovalService.OpenRequest(
                    envelope(
                        pending.action(),
                        pending.resolved(),
                        decision.policy().orElseThrow(),
                        0,
                        2),
                    pending.action(),
                    pending.resolved(),
                    facts(decision, 0),
                    Optional.empty()))
            .approvalId();

    // A reviewer narrows the task (drops the third order): applied at once, version 2.
    TaskContract narrower =
        TaskFixture.contract(
            TEMPLATE,
            task.taskId(),
            2,
            task.tenant(),
            orders.subList(0, 2),
            task.ceilings(),
            task.validity().notBefore(),
            Duration.between(task.validity().notBefore(), task.validity().expiresAt()).toSeconds(),
            task.provenance().createdBy(),
            CUSTOMER);
    TaskAdministration tasks =
        new TaskAdministration(
            new Transactions(world.dataSource(DbRole.CONTROL)),
            new TaskAdministration.Settings(Duration.ofHours(1)));
    TaskAdministration.ChangeResult change =
        tasks.proposeChange(alice(), task.taskId().value(), narrower, "narrow");
    assertThat(change.status()).isEqualTo("PUBLISHED");
    AuthorityInvalidation.Report report = change.invalidation().orElseThrow();
    assertThat(report.invalidatedApprovals()).isEqualTo(1);
    assertThat(report.unknownReservations()).isEqualTo(1);

    assertThat(
            world
                .query("select status from fuzegate.approval_requests where approval_id = ?", id)
                .get(0)
                .get("status"))
        .isEqualTo("INVALIDATED");
    assertThat(plain.currentState(pending.actionId())).isEqualTo("DENIED");
    // Nothing was reset or reversed: the UNKNOWN hold, every budget account and the provider's
    // record of the in-flight refund are exactly as before.
    assertThat(world.reservationState(unknown.actionId().orElseThrow())).isEqualTo("HELD_UNKNOWN");
    assertThat(world.accountSum(task, "MONEY_MINOR_UNITS", "reserved_amount"))
        .isEqualTo(reservedBefore);
    assertThat(
            world.query(
                "select account_id, limit_amount, reserved_amount, consumed_amount"
                    + " from fuzegate.budget_accounts order by account_id"))
        .isEqualTo(accountsBefore);
    assertThat(world.providerRefunds(List.of(orders.get(0)))).hasSize(1);
    assertThat(world.providerRefunds(List.of(orders.get(1)))).isEmpty();
    // A request still bound to version 1 is stale for the decision point.
    Prepared stale = plain.awaitingApproval(task, "run-p7-s", orders.get(1), 1_000, 2);
    assertThat(stale.stopped()).isPresent();
    assertThat(stale.stopped().get().stage()).isEqualTo(Stage.POLICY_DENIED);
    world.evidence(
        "amendment",
        Map.of(
            "change_id", change.changeId(),
            "report", report.toString(),
            "unknown_action", unknown.actionId().orElseThrow(),
            "reserved_before_and_after", reservedBefore,
            "stale_request", stale.stopped().get().evidence()));
  }
}
