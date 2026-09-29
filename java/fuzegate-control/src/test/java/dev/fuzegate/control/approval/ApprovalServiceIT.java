package dev.fuzegate.control.approval;

import static dev.fuzegate.control.ControlWorld.ALICE;
import static dev.fuzegate.control.ControlWorld.BOB;
import static dev.fuzegate.control.ControlWorld.CAROL;
import static dev.fuzegate.control.ControlWorld.DAVE;
import static dev.fuzegate.control.ControlWorld.INITIATOR;
import static dev.fuzegate.control.ControlWorld.human;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.ControlWorld;
import dev.fuzegate.control.human.MfaAssurance;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.approval.ApprovalRules.Decision;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.domain.approval.DecisionFacts;
import dev.fuzegate.domain.approval.UnverifiedText;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import dev.fuzegate.testing.DbRole;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Exact-action approvals on real PostgreSQL (INV-06, AT-APPR-01, 02, 04, 05, 06, 08): the control
 * service connects as its own runtime role; the owning role stands in for the broker.
 */
class ApprovalServiceIT {

  private static final ControlWorld WORLD = new ControlWorld("approvals");
  private static final Map<ConfirmationField, String> CONFIRM_2500 =
      Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "25.00 USD");

  private final ApprovalService approvals = WORLD.approvals();

  private ApprovalFixture.Refund awaiting(ApprovalFixture fixture) throws SQLException {
    ApprovalFixture.Refund refund = fixture.build();
    WORLD.awaitingApproval(refund);
    return refund;
  }

  private ApprovalFixture.Refund awaiting() throws SQLException {
    TaskContract task = WORLD.newActiveTask();
    return awaiting(ControlWorld.fixture(task, 2));
  }

  private static ApprovalService.OpenRequest open(ApprovalFixture.Refund r, String rationale) {
    return new ApprovalService.OpenRequest(
        r.envelope(), r.action(), r.refund(), r.decision(), Optional.ofNullable(rationale));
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

  private Digest preview(ApprovalFixture.Refund r) {
    return r.preview().digest();
  }

  @Test
  @Tag("AT-APPR-01")
  void theApproverSeesTheTrustedPreviewAndTheRationaleOnlyAsUnverified() throws SQLException {
    ApprovalFixture.Refund refund = awaiting();
    String id = approvals.open(open(refund, "Tiny goodwill fix, nothing important.")).approvalId();
    String view = CanonicalJson.string(approvals.view(human(ALICE), id).json());
    assertThat(view)
        .contains("\"trusted_preview\"")
        .contains("\"trusted_preview_digest\":\"" + preview(refund).value() + "\"")
        .contains("\"display\":\"25.00 USD\"")
        .contains("\"reversibility\":\"IRREVERSIBLE\"")
        .contains(UnverifiedText.LABEL)
        .contains("Tiny goodwill fix")
        .doesNotContain("signature")
        .doesNotContain("nonce");
    assertThat(approvals.queue(human(ALICE), 50).stream().map(ApprovalView::approvalId))
        .contains(id);
  }

  @Test
  @Tag("AT-APPR-08")
  void anIdenticalRequestIsDeduplicatedAndAHardDenialCannotBeOpened() throws SQLException {
    ApprovalFixture.Refund refund = awaiting();
    ApprovalService.Opened first = approvals.open(open(refund, null));
    ApprovalService.Opened again = approvals.open(open(refund, "retry"));
    assertThat(again.approvalId()).isEqualTo(first.approvalId());
    assertThat(again.deduplicated()).isTrue();

    ApprovalFixture.Refund other = awaiting();
    DecisionFacts denied =
        new DecisionFacts(
            DecisionOutcome.DENY,
            "TASK_SCOPE_VIOLATION",
            List.of(),
            other.decision().policy(),
            List.of(),
            "NONE",
            other.decision().riskRevision());
    assertThat(
            rejection(
                () ->
                    approvals.open(
                        new ApprovalService.OpenRequest(
                            other.envelope(),
                            other.action(),
                            other.refund(),
                            denied,
                            Optional.empty()))))
        .isEqualTo(ApprovalRejection.HARD_DENIED);
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.approval_requests where action_id = ?",
                other.action().actionId().value()))
        .isZero();
  }

  @Test
  @Tag("AT-APPR-08")
  void aFullQueueOrARateLimitRefusesAndNothingIsEverAutoApproved() throws SQLException {
    ControlWorld world = new ControlWorld("approvals_queue");
    ApprovalService small =
        world.approvals(
            new ApprovalService.Settings(Duration.ofMinutes(15), 100, 3), Duration.ofMinutes(5));
    TaskContract task = world.newActiveTask();
    int opened = 0;
    ApprovalRejection last = null;
    for (int i = 0; i < 6; i++) {
      ApprovalFixture.Refund r = ControlWorld.fixture(task, 2).build();
      world.awaitingApproval(r);
      try {
        small.open(open(r, null));
        opened++;
      } catch (ControlRejectedException e) {
        last = e.rejection();
      }
    }
    assertThat(opened).isEqualTo(3);
    assertThat(last).isEqualTo(ApprovalRejection.QUEUE_FULL);
    ApprovalService limited =
        world.approvals(
            new ApprovalService.Settings(Duration.ofMinutes(15), 3, 1_000), Duration.ofMinutes(5));
    ApprovalFixture.Refund r = ControlWorld.fixture(task, 2).build();
    world.awaitingApproval(r);
    assertThat(rejection(() -> limited.open(open(r, null))))
        .isEqualTo(ApprovalRejection.RATE_LIMITED);
    assertThat(
            world.count(
                "select count(*) from fuzegate.approval_requests where status <> 'PENDING'"))
        .isZero();
    assertThat(world.count("select count(*) from fuzegate.approval_grants")).isZero();
  }

  @Test
  @Tag("AT-APPR-02")
  @Tag("AT-APPR-06")
  void anApprovalIssuesOneSignedGrantBindingTheEnvelopeAndReturnsNoGrant() throws SQLException {
    ApprovalFixture.Refund refund = awaiting();
    String id = approvals.open(open(refund, null)).approvalId();
    ApprovalService.DecisionResult result =
        approvals.decide(human(ALICE), id, Decision.APPROVE, preview(refund), CONFIRM_2500);
    assertThat(result).isEqualTo(new ApprovalService.DecisionResult("APPROVED", 1, 1));
    // The result type has no grant; the grant is only in the database for trusted consumers.
    assertThat(ApprovalService.DecisionResult.class.getRecordComponents()).hasSize(3);
    SignedGrant grant = grant(id);
    assertThat(grant.grant().approvers()).containsExactly(new PrincipalId(ALICE));
    assertThat(grant.grant().binds(refund.envelope())).isTrue();
    assertThat(
            new GrantVerifier(WORLD.trust, Duration.ofSeconds(5))
                .verify(grant, refund.envelope(), refund.envelope().executor(), Instant.now())
                .valid())
        .isTrue();
    assertThat(Duration.between(grant.grant().issuedAt(), grant.grant().expiresAt()))
        .isEqualTo(Duration.ofMinutes(5));
    assertThat(WORLD.actionState(refund.action().actionId().value()))
        .as("the broker, not the control plane, moves the action to READY after re-checks")
        .isEqualTo("AWAITING_APPROVAL");
  }

  @Test
  @Tag("AT-APPR-04")
  @Tag("AT-APPR-05")
  void dualControlNeedsTwoDistinctApproversAndNeverTheInitiator() throws SQLException {
    TaskContract task = WORLD.newActiveTask();
    ApprovalFixture fixture = ControlWorld.fixture(task, 2);
    fixture.amountMinor = 6_000;
    fixture.obligations = List.of(ApprovalFixture.PRIVILEGED, ApprovalFixture.DUAL);
    ApprovalFixture.Refund refund = awaiting(fixture);
    String id = approvals.open(open(refund, null)).approvalId();
    Map<ConfirmationField, String> confirm =
        Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "60.00 USD");
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(INITIATOR), id, Decision.APPROVE, preview(refund), confirm)))
        .isEqualTo(ApprovalRejection.SELF_APPROVAL_FORBIDDEN);
    assertThat(
            approvals.decide(human(ALICE), id, Decision.APPROVE, preview(refund), confirm).status())
        .isEqualTo("PENDING");
    assertThat(
            rejection(
                () ->
                    approvals.decide(human(ALICE), id, Decision.APPROVE, preview(refund), confirm)))
        .isEqualTo(ApprovalRejection.ALREADY_DECIDED);
    assertThat(
            WORLD.count("select count(*) from fuzegate.approval_grants where approval_id = ?", id))
        .isZero();
    assertThat(approvals.decide(human(BOB), id, Decision.APPROVE, preview(refund), confirm))
        .isEqualTo(new ApprovalService.DecisionResult("APPROVED", 2, 2));
    assertThat(grant(id).grant().approvers())
        .containsExactlyInAnyOrder(new PrincipalId(ALICE), new PrincipalId(BOB));
  }

  @Test
  @Tag("AT-APPR-04")
  @Tag("AT-APPR-07")
  void wrongRoleMissingMfaAndCrossTenantApproversAreRefused() throws SQLException {
    ApprovalFixture.Refund refund = awaiting();
    String id = approvals.open(open(refund, null)).approvalId();
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(CAROL), id, Decision.APPROVE, preview(refund), CONFIRM_2500)))
        .isEqualTo(ApprovalRejection.APPROVER_ROLE_MISSING);
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(ControlWorld.TENANT, ALICE, MfaAssurance.NONE),
                        id,
                        Decision.APPROVE,
                        preview(refund),
                        CONFIRM_2500)))
        .isEqualTo(ApprovalRejection.MFA_REQUIRED);
    // Another tenant's approver cannot even see that the request exists.
    assertThat(rejection(() -> approvals.view(human(DAVE), id)))
        .isEqualTo(ApprovalRejection.NOT_FOUND);
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(DAVE), id, Decision.APPROVE, preview(refund), CONFIRM_2500)))
        .isEqualTo(ApprovalRejection.NOT_FOUND);
    assertThat(approvals.queue(human(DAVE), 50)).isEmpty();
    assertThat(
            WORLD.count("select count(*) from fuzegate.approval_votes where approval_id = ?", id))
        .isZero();
  }

  @Test
  @Tag("AT-APPR-05")
  void typedConfirmationMustMatchAndTheReviewedPreviewMustBeCurrent() throws SQLException {
    ApprovalFixture.Refund refund = awaiting();
    String id = approvals.open(open(refund, null)).approvalId();
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(ALICE), id, Decision.APPROVE, preview(refund), Map.of())))
        .isEqualTo(ApprovalRejection.CONFIRMATION_REQUIRED);
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(ALICE),
                        id,
                        Decision.APPROVE,
                        preview(refund),
                        Map.of(
                            ConfirmationField.TARGET,
                            "order-A-1",
                            ConfirmationField.AMOUNT,
                            "25 USD"))))
        .isEqualTo(ApprovalRejection.CONFIRMATION_MISMATCH);
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(ALICE),
                        id,
                        Decision.APPROVE,
                        new Digest("sha256:" + "0".repeat(64)),
                        CONFIRM_2500)))
        .isEqualTo(ApprovalRejection.PREVIEW_CHANGED);
    assertThat(
            WORLD.count("select count(*) from fuzegate.approval_votes where approval_id = ?", id))
        .isZero();
  }

  @Test
  @Tag("AT-APPR-08")
  void aDenyIsFinalAndDeniesTheAction() throws SQLException {
    ApprovalFixture.Refund refund = awaiting();
    String id = approvals.open(open(refund, null)).approvalId();
    assertThat(
            approvals.decide(human(ALICE), id, Decision.DENY, preview(refund), Map.of()).status())
        .isEqualTo("DENIED");
    assertThat(WORLD.actionState(refund.action().actionId().value())).isEqualTo("DENIED");
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(BOB), id, Decision.APPROVE, preview(refund), CONFIRM_2500)))
        .isEqualTo(ApprovalRejection.APPROVAL_CLOSED);
    assertThat(
            WORLD.count("select count(*) from fuzegate.approval_grants where approval_id = ?", id))
        .isZero();
  }

  @Test
  @Tag("AT-APPR-08")
  void anExpiredRequestDeniesItsActionAndCanNoLongerBeApproved() throws Exception {
    ApprovalService quick =
        WORLD.approvals(
            new ApprovalService.Settings(Duration.ofSeconds(1), 100, 1_000), Duration.ofMinutes(5));
    ApprovalFixture.Refund refund = awaiting();
    String id = quick.open(open(refund, null)).approvalId();
    // Wait for the database clock (not a timing assumption about the service).
    for (int i = 0;
        i < 100
            && WORLD.count(
                    "select count(*) from fuzegate.approval_requests where approval_id = ?"
                        + " and expires_at <= now()",
                    id)
                == 0;
        i++) {
      Thread.sleep(50);
    }
    assertThat(
            rejection(
                () ->
                    quick.decide(
                        human(ALICE), id, Decision.APPROVE, preview(refund), CONFIRM_2500)))
        .isEqualTo(ApprovalRejection.APPROVAL_EXPIRED);
    assertThat(quick.expireDue(100)).isGreaterThanOrEqualTo(1);
    assertThat(
            WORLD.single("select status from fuzegate.approval_requests where approval_id = ?", id))
        .isEqualTo("EXPIRED");
    assertThat(WORLD.actionState(refund.action().actionId().value())).isEqualTo("DENIED");
    assertThat(
            WORLD.count("select count(*) from fuzegate.approval_grants where approval_id = ?", id))
        .isZero();
  }

  @Test
  void onlyTheInitiatorCanWithdrawAPendingRequest() throws SQLException {
    ApprovalFixture.Refund refund = awaiting();
    String id = approvals.open(open(refund, null)).approvalId();
    assertThat(rejection(() -> approvals.cancel(human(BOB), id)))
        .isEqualTo(ApprovalRejection.NOT_AUTHORIZED);
    approvals.cancel(human(INITIATOR), id);
    assertThat(
            WORLD.single("select status from fuzegate.approval_requests where approval_id = ?", id))
        .isEqualTo("CANCELLED");
    assertThat(WORLD.actionState(refund.action().actionId().value())).isEqualTo("CANCELLED");
  }

  @Test
  @Tag("FS-09")
  void aTaskThatChangedStateVoidsOpeningAndDeciding() throws SQLException {
    TaskContract task = WORLD.newActiveTask();
    ApprovalFixture.Refund refund = awaiting(ControlWorld.fixture(task, 2));
    String id = approvals.open(open(refund, null)).approvalId();
    ApprovalFixture.Refund second = awaiting(ControlWorld.fixture(task, 2));
    WORLD.owner(
        "update fuzegate.tasks set lifecycle_state = 'PAUSED', lifecycle_generation = 3"
            + " where task_id = ?",
        task.taskId().value());
    assertThat(rejection(() -> approvals.open(open(second, null))))
        .isEqualTo(ApprovalRejection.TASK_STALE);
    assertThat(
            rejection(
                () ->
                    approvals.decide(
                        human(ALICE), id, Decision.APPROVE, preview(refund), CONFIRM_2500)))
        .isEqualTo(ApprovalRejection.TASK_STALE);
  }

  /**
   * Defence in depth: the database refuses what the service refuses, even for statements written
   * directly with the control role.
   */
  @Test
  @Tag("AT-APPR-04")
  @Tag("AT-APPR-08")
  void theDatabaseRepeatsTheApprovalRulesForTheControlRole() throws SQLException {
    TaskContract task = WORLD.newActiveTask();
    ApprovalFixture fixture = ControlWorld.fixture(task, 2);
    fixture.obligations = List.of(ApprovalFixture.PRIVILEGED, ApprovalFixture.DUAL);
    ApprovalFixture.Refund refund = awaiting(fixture);
    String id = approvals.open(open(refund, null)).approvalId();
    String vote =
        "insert into fuzegate.approval_votes (approval_id, approver_id, tenant_id, decision,"
            + " idp_issuer, idp_subject, auth_time, mfa_assurance, preview_digest,"
            + " confirmation_digest) values (?, ?, ?, 'APPROVE', ?, ?, now(), ?, ?, ?)";
    String digest = preview(refund).value();
    // Self-approval under dual control.
    assertSqlState(
        "42501",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                vote,
                id,
                INITIATOR,
                ControlWorld.TENANT,
                ControlWorld.ISSUER,
                "sub-support-lead-01",
                "IDP_ASSERTED",
                digest,
                digest));
    // An approver without the role.
    assertSqlState(
        "42501",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                vote,
                id,
                CAROL,
                ControlWorld.TENANT,
                ControlWorld.ISSUER,
                "sub-carol",
                "IDP_ASSERTED",
                digest,
                digest));
    // No MFA.
    assertSqlState(
        "42501",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                vote,
                id,
                ALICE,
                ControlWorld.TENANT,
                ControlWorld.ISSUER,
                "sub-alice",
                "NONE",
                digest,
                digest));
    // Approved without votes, and a grant for a pending request.
    assertSqlState(
        "23514",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                "update fuzegate.approval_requests set status = 'APPROVED',"
                    + " status_reason = 'FORCED' where approval_id = ?",
                id));
    // One approval of two is still not an approval.
    WORLD.as(
        DbRole.CONTROL,
        vote,
        id,
        ALICE,
        ControlWorld.TENANT,
        ControlWorld.ISSUER,
        "sub-alice",
        "IDP_ASSERTED",
        digest,
        digest);
    assertSqlState(
        "23514",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                "update fuzegate.approval_requests set status = 'APPROVED',"
                    + " status_reason = 'FORCED' where approval_id = ?",
                id));
    // The control role cannot act as the broker.
    assertSqlState(
        "42501",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                "update fuzegate.actions set state = 'READY', state_version = state_version + 1"
                    + " where action_id = ?",
                refund.action().actionId().value()));
    // The request is immutable except for its status: no column grant for the control role, and
    // the trigger refuses it even for the owning role.
    assertSqlState(
        "42501",
        () ->
            WORLD.as(
                DbRole.CONTROL,
                "update fuzegate.approval_requests set approvals_required = 1 where approval_id = ?",
                id));
    assertSqlState(
        "23514",
        () ->
            WORLD.owner(
                "update fuzegate.approval_requests set approvals_required = 1, tier = 'PRIVILEGED',"
                    + " self_approval_allowed = true where approval_id = ?",
                id));
    assertSqlState(
        "42501",
        () ->
            WORLD.as(
                DbRole.CONTROL, "delete from fuzegate.approval_votes where approval_id = ?", id));
  }

  /** TINV-09 / AT-TASK-18: approving an action leaves the task contract exactly as it was. */
  @Test
  @Tag("AT-TASK-18")
  @Tag("TINV-09")
  void anActionApprovalNeverAmendsTheTaskContract() throws SQLException {
    TaskContract task = WORLD.newActiveTask();
    ApprovalFixture.Refund refund = awaiting(ControlWorld.fixture(task, 2));
    List<List<Object>> before =
        WORLD.query(
            "select current_contract_version, lifecycle_generation, lifecycle_state"
                + " from fuzegate.tasks where task_id = ?",
            task.taskId().value());
    String id = approvals.open(open(refund, null)).approvalId();
    approvals.decide(human(ALICE), id, Decision.APPROVE, preview(refund), CONFIRM_2500);
    assertThat(
            WORLD.query(
                "select current_contract_version, lifecycle_generation, lifecycle_state"
                    + " from fuzegate.tasks where task_id = ?",
                task.taskId().value()))
        .isEqualTo(before);
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.task_contract_versions where task_id = ?",
                task.taskId().value()))
        .isEqualTo(1);
  }

  private static SignedGrant grant(String approvalId) throws SQLException {
    List<Object> row =
        WORLD
            .query(
                "select canonical_body, signing_key_id, signature from fuzegate.approval_grants"
                    + " where approval_id = ?",
                approvalId)
            .get(0);
    ApprovalGrant grant =
        Contracts.parseTrusted(
            (byte[]) row.get(0), ApprovalGrant.SCHEMA, ApprovalGrant::fromFields);
    return new SignedGrant(grant, (String) row.get(1), (String) row.get(2));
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
