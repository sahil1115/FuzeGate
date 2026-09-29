package dev.fuzegate.control.approval;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.control.human.HumanDirectory;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.store.ActionTransitions;
import dev.fuzegate.control.store.Sql;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.domain.approval.ApprovalPreview;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.approval.ApprovalRequirement;
import dev.fuzegate.domain.approval.ApprovalRules;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.domain.approval.DecisionFacts;
import dev.fuzegate.domain.approval.RefundPreviews;
import dev.fuzegate.domain.approval.TypedConfirmation;
import dev.fuzegate.domain.approval.UnverifiedText;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Exact-action approvals (source plan section 7, INV-06, AT-APPR-01..08).
 *
 * <ul>
 *   <li>{@link #open}: a trusted caller (the broker, Phase 10) opens a request for a
 *       REQUIRE_APPROVAL decision. A DENY is never approvable. The trusted preview is built from
 *       authoritative state; without it the action is held. Requests are deduplicated per exact
 *       envelope, rate-limited per initiating principal and capped per tenant: a full queue refuses
 *       new requests, it never approves anything.
 *   <li>{@link #decide}: a human votes on the preview they saw. Tenant scoping, roles, separation
 *       of duties, MFA, freshness and typed confirmation apply. The request is approved only with
 *       enough distinct approvals and no deny; then a signed grant is stored for trusted consumers
 *       only. A deny is final.
 *   <li>{@link #cancel} and {@link #expireDue}: the requester may withdraw; pending requests expire
 *       into a denial, never an approval.
 * </ul>
 */
public final class ApprovalService {

  /**
   * Service limits.
   *
   * @param requestTtl how long a request stays pending
   * @param perPrincipalPerMinute most new requests per initiating principal per minute
   * @param maxPendingPerTenant most pending requests per tenant
   */
  public record Settings(Duration requestTtl, int perPrincipalPerMinute, int maxPendingPerTenant) {
    public Settings {
      if (requestTtl.isNegative()
          || requestTtl.isZero()
          || requestTtl.compareTo(Duration.ofHours(24)) > 0
          || perPrincipalPerMinute < 1
          || maxPendingPerTenant < 1) {
        throw new IllegalArgumentException("FG-CFG-CONTROL-APPROVAL: invalid approval limits");
      }
    }
  }

  /**
   * What the trusted caller supplies to open a request.
   *
   * @param envelope exact-action approval envelope (bound mutable state, executor, tier)
   * @param action trusted resolved action
   * @param refund trusted resolution against the protected system
   * @param decision the policy decision
   * @param rationale agent-supplied rationale (shown only as unverified)
   */
  public record OpenRequest(
      ApprovalEnvelope envelope,
      ResolvedAction action,
      ResolvedRefund refund,
      DecisionFacts decision,
      Optional<String> rationale) {}

  /**
   * An opened (or deduplicated) request.
   *
   * @param approvalId request id
   * @param deduplicated whether an identical pending request already existed
   */
  public record Opened(String approvalId, boolean deduplicated) {}

  /**
   * The state of a request after a decision. It never carries the grant.
   *
   * @param status request status
   * @param approvals distinct approvals recorded
   * @param required approvals required
   */
  public record DecisionResult(String status, int approvals, int required) {}

  private final Transactions tx;
  private final GrantIssuer grants;
  private final Settings settings;

  public ApprovalService(Transactions tx, GrantIssuer grants, Settings settings) {
    this.tx = tx;
    this.grants = grants;
    this.settings = settings;
  }

  public Opened open(OpenRequest request) {
    DecisionFacts decision = request.decision();
    if (decision.outcome() == DecisionOutcome.DENY) {
      throw new ControlRejectedException(ApprovalRejection.HARD_DENIED);
    }
    Optional<ApprovalRequirement> requirement =
        ApprovalRequirement.of(decision.obligations(), request.action().effect());
    if (decision.outcome() != DecisionOutcome.REQUIRE_APPROVAL || requirement.isEmpty()) {
      throw new ControlRejectedException(ApprovalRejection.APPROVAL_NOT_REQUIRED);
    }
    ApprovalEnvelope envelope = request.envelope();
    ApprovalPreview preview;
    try {
      preview =
          RefundPreviews.of(
              envelope, request.action(), request.refund(), decision, requirement.get());
    } catch (RefundPreviews.PreviewUnavailableException e) {
      throw new ControlRejectedException(ApprovalRejection.PREVIEW_UNAVAILABLE);
    }
    Optional<UnverifiedText> rationale = UnverifiedText.of(request.rationale());
    return tx.run(c -> open(c, envelope, request.action(), requirement.get(), preview, rationale));
  }

  /**
   * What the broker supplies to open a reply approval (Phase 12).
   *
   * @param envelope exact-action approval envelope
   * @param action trusted resolved action
   * @param reply trusted reply resolution (descriptors only)
   * @param decision the policy decision
   * @param rationale agent-supplied rationale (shown only as unverified)
   */
  public record ReplyOpenRequest(
      ApprovalEnvelope envelope,
      ResolvedAction action,
      dev.fuzegate.domain.release.ResolvedReply reply,
      DecisionFacts decision,
      Optional<String> rationale) {}

  /** Opens a reply approval with its trusted preview (see {@link #open(OpenRequest)}). */
  public Opened openReply(ReplyOpenRequest request) {
    DecisionFacts decision = request.decision();
    if (decision.outcome() == DecisionOutcome.DENY) {
      throw new ControlRejectedException(ApprovalRejection.HARD_DENIED);
    }
    Optional<ApprovalRequirement> requirement =
        ApprovalRequirement.of(decision.obligations(), request.action().effect());
    if (decision.outcome() != DecisionOutcome.REQUIRE_APPROVAL || requirement.isEmpty()) {
      throw new ControlRejectedException(ApprovalRejection.APPROVAL_NOT_REQUIRED);
    }
    ApprovalEnvelope envelope = request.envelope();
    Optional<UnverifiedText> rationale = UnverifiedText.of(request.rationale());
    return tx.run(
        c -> {
          dev.fuzegate.domain.release.RunLabel label = dev.fuzegate.domain.release.RunLabel.EMPTY;
          var stored =
              Sql.row(
                  c,
                  "select tenant_id, data_classes, subjects from fuzegate.run_labels where run_id = ?",
                  envelope.identity().run().value());
          if (stored.isPresent()) {
            var row = stored.get();
            if (!envelope.identity().tenant().value().equals(row.get("tenant_id")))
              throw new ControlRejectedException(ApprovalRejection.PREVIEW_UNAVAILABLE);
            label =
                dev.fuzegate.domain.release.RunLabel.of(
                    java.util.Arrays.asList(
                        (String[]) ((java.sql.Array) row.get("data_classes")).getArray()),
                    java.util.Arrays.asList(
                        (String[]) ((java.sql.Array) row.get("subjects")).getArray()));
          }
          ApprovalPreview preview;
          try {
            preview =
                dev.fuzegate.domain.approval.ReplyPreviews.of(
                    envelope,
                    request.action(),
                    request.reply(),
                    label,
                    decision,
                    requirement.get());
          } catch (RefundPreviews.PreviewUnavailableException e) {
            throw new ControlRejectedException(ApprovalRejection.PREVIEW_UNAVAILABLE);
          }
          return open(c, envelope, request.action(), requirement.get(), preview, rationale);
        });
  }

  private Opened open(
      Connection c,
      ApprovalEnvelope envelope,
      ResolvedAction action,
      ApprovalRequirement requirement,
      ApprovalPreview preview,
      Optional<UnverifiedText> rationale)
      throws SQLException {
    String tenant = envelope.identity().tenant().value();
    if (!taskIsCurrent(c, envelope)) {
      throw new ControlRejectedException(ApprovalRejection.TASK_STALE);
    }
    // Serialize opening per tenant, so the rate limit and the queue cap hold across replicas.
    Sql.row(c, "select pg_advisory_xact_lock(hashtextextended(?, 0))", "approval-open:" + tenant);
    Optional<Map<String, Object>> duplicate =
        Sql.row(
            c,
            "select approval_id from fuzegate.approval_requests where tenant_id = ?"
                + " and envelope_digest = ? and status = 'PENDING'",
            tenant,
            envelope.digest().value());
    if (duplicate.isPresent()) {
      return new Opened((String) duplicate.get().get("approval_id"), true);
    }
    long recent =
        Sql.count(
            c,
            "select count(*) from fuzegate.approval_requests where tenant_id = ?"
                + " and initiating_principal = ? and created_at > now() - interval '1 minute'",
            tenant,
            envelope.identity().initiatingPrincipal().value());
    if (recent >= settings.perPrincipalPerMinute()) {
      throw new ControlRejectedException(ApprovalRejection.RATE_LIMITED);
    }
    long pending =
        Sql.count(
            c,
            "select count(*) from fuzegate.approval_requests where tenant_id = ?"
                + " and status = 'PENDING'",
            tenant);
    if (pending >= settings.maxPendingPerTenant()) {
      throw new ControlRejectedException(ApprovalRejection.QUEUE_FULL);
    }
    // The same action with a changed envelope: the old pending request is void.
    for (Map<String, Object> live :
        Sql.rows(
            c,
            "select approval_id, status from fuzegate.approval_requests where action_id = ?"
                + " and status in ('PENDING', 'APPROVED') for update",
            envelope.actionId().value())) {
      if (!"PENDING".equals(live.get("status"))) {
        throw new ControlRejectedException(ApprovalRejection.ACTION_STATE);
      }
      Sql.update(
          c,
          "update fuzegate.approval_requests set status = 'INVALIDATED',"
              + " status_reason = 'SUPERSEDED' where approval_id = ?",
          live.get("approval_id"));
    }
    String approvalId = "apr-" + UUID.randomUUID();
    Sql.update(
        c,
        "insert into fuzegate.approval_requests (approval_id, tenant_id, action_id, operation,"
            + " initiating_principal, run_id, task_id, contract_version, contract_digest,"
            + " lifecycle_generation, action_digest, envelope_digest, executor_id, tier,"
            + " approvals_required, initiator_must_approve, self_approval_allowed,"
            + " approver_role_required, mfa_required, typed_confirmation, preview_digest,"
            + " envelope_body, preview_body, rationale, status, expires_at)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
            + " 'PENDING', now() + make_interval(secs => ?))",
        approvalId,
        tenant,
        envelope.actionId().value(),
        action.arguments().operation().wire(),
        envelope.identity().initiatingPrincipal().value(),
        envelope.identity().run().value(),
        envelope.task().taskId().value(),
        envelope.task().contractVersion(),
        envelope.task().contractDigest().value(),
        envelope.state().taskLifecycleGeneration(),
        envelope.actionDigest().value(),
        envelope.digest().value(),
        envelope.executor().value(),
        requirement.tier().wire(),
        requirement.approvalsRequired(),
        requirement.initiatorMustApprove(),
        requirement.selfApprovalAllowed(),
        requirement.approverRoleRequired(),
        requirement.mfaRequired(),
        !requirement.typedConfirmation().isEmpty(),
        preview.digest().value(),
        CanonicalJson.bytes(envelope.toJson()),
        CanonicalJson.bytes(preview.body()),
        rationale.map(UnverifiedText::text).orElse(null),
        (double) settings.requestTtl().toSeconds());
    return new Opened(approvalId, false);
  }

  /** Pending requests in the caller's tenant, oldest first (the approver's queue). */
  public List<ApprovalView> queue(HumanPrincipal caller, int limit) {
    return tx.run(
        c -> {
          List<ApprovalView> out = new ArrayList<>();
          for (Map<String, Object> row :
              Sql.rows(
                  c,
                  "select * from fuzegate.approval_requests where tenant_id = ?"
                      + " and status = 'PENDING' order by created_at, approval_id limit ?",
                  caller.tenant().value(),
                  Math.min(Math.max(limit, 1), 100))) {
            out.add(view(c, row));
          }
          return out;
        });
  }

  /** One request, only within the caller's tenant (another tenant's request is NOT_FOUND). */
  public ApprovalView view(HumanPrincipal caller, String approvalId) {
    return tx.run(c -> view(c, load(c, caller, approvalId, false)));
  }

  /**
   * Records one human decision on the preview the human saw.
   *
   * @param caller authenticated approver (tenant from the trusted mapping)
   * @param approvalId request
   * @param decision APPROVE or DENY
   * @param previewDigest digest of the preview the approver reviewed
   * @param confirmation typed key fields
   */
  public DecisionResult decide(
      HumanPrincipal caller,
      String approvalId,
      ApprovalRules.Decision decision,
      Digest previewDigest,
      Map<ConfirmationField, String> confirmation) {
    return tx.run(c -> decide(c, caller, approvalId, decision, previewDigest, confirmation));
  }

  private DecisionResult decide(
      Connection c,
      HumanPrincipal caller,
      String approvalId,
      ApprovalRules.Decision decision,
      Digest previewDigest,
      Map<ConfirmationField, String> confirmation)
      throws SQLException {
    // Lock order: the task (FOR SHARE, inside task_is_current), then the request.
    Map<String, Object> peek = load(c, caller, approvalId, false);
    boolean current =
        Sql.bool(
            c,
            "select fuzegate.task_is_current(?, ?, cast(? as integer), cast(? as bigint)) as current",
            peek.get("tenant_id"),
            peek.get("task_id"),
            peek.get("contract_version"),
            peek.get("lifecycle_generation"));
    Map<String, Object> row = load(c, caller, approvalId, true);
    if (!"PENDING".equals(row.get("status"))) {
      throw new ControlRejectedException(ApprovalRejection.APPROVAL_CLOSED);
    }
    if (Sql.bool(c, "select now() >= ? as expired", row.get("expires_at"))) {
      throw new ControlRejectedException(ApprovalRejection.APPROVAL_EXPIRED);
    }
    if (!previewDigest.value().equals(row.get("preview_digest"))) {
      throw new ControlRejectedException(ApprovalRejection.PREVIEW_CHANGED);
    }
    if (!current) {
      throw new ControlRejectedException(ApprovalRejection.TASK_STALE);
    }
    ApprovalPreview preview = preview(row);
    ApprovalRequirement requirement = requirement(row, preview);
    PrincipalId initiator = new PrincipalId((String) row.get("initiating_principal"));
    Operation operation = operation((String) row.get("operation"));
    boolean role =
        HumanDirectory.holds(
            c,
            caller.tenant(),
            caller.principal(),
            HumanDirectory.Role.ACTION_APPROVER,
            Optional.of(operation));
    List<ApprovalRules.Vote> prior = votes(c, approvalId);
    Optional<ApprovalRejection> refused =
        ApprovalRules.admissible(
            requirement,
            initiator,
            new ApprovalRules.Approver(caller.principal(), role, caller.auth().mfa().present()),
            prior,
            decision);
    if (refused.isPresent()) {
      throw new ControlRejectedException(refused.get());
    }
    Optional<Digest> confirmed = Optional.empty();
    if (decision == ApprovalRules.Decision.APPROVE) {
      Optional<ApprovalRejection> typed =
          TypedConfirmation.check(
              requirement.typedConfirmation(), preview.confirmationValues(), confirmation);
      if (typed.isPresent()) {
        throw new ControlRejectedException(typed.get());
      }
      if (!requirement.typedConfirmation().isEmpty()) {
        confirmed = Optional.of(TypedConfirmation.digest(previewDigest, confirmation));
      }
    }
    Sql.update(
        c,
        "insert into fuzegate.approval_votes (approval_id, approver_id, tenant_id, decision,"
            + " idp_issuer, idp_subject, auth_time, mfa_assurance, preview_digest,"
            + " confirmation_digest) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        approvalId,
        caller.principal().value(),
        caller.tenant().value(),
        decision.name(),
        caller.auth().issuer(),
        caller.auth().subject(),
        caller.auth().authTime(),
        caller.auth().mfa().name(),
        previewDigest.value(),
        confirmed.map(Digest::value).orElse(null));
    List<ApprovalRules.Vote> all = votes(c, approvalId);
    ApprovalRules.Tally tally = ApprovalRules.tally(requirement, all);
    int approvals =
        (int) all.stream().filter(v -> v.decision() == ApprovalRules.Decision.APPROVE).count();
    switch (tally) {
      case DENIED -> {
        Sql.update(
            c,
            "update fuzegate.approval_requests set status = 'DENIED',"
                + " status_reason = 'APPROVER_DENIED' where approval_id = ?",
            approvalId);
        ActionTransitions.move(
            c, (String) row.get("action_id"), "AWAITING_APPROVAL", "DENIED", "APPROVER_DENIED");
      }
      case APPROVED -> {
        Sql.update(
            c,
            "update fuzegate.approval_requests set status = 'APPROVED',"
                + " status_reason = 'QUORUM_REACHED' where approval_id = ?",
            approvalId);
        List<PrincipalId> approvers =
            all.stream()
                .filter(v -> v.decision() == ApprovalRules.Decision.APPROVE)
                .map(ApprovalRules.Vote::approver)
                .toList();
        grants.issue(c, approvalId, envelope(row), approvers);
      }
      case PENDING -> {
        // Waiting for further approvers; nothing else changes.
      }
    }
    return new DecisionResult(
        tally == ApprovalRules.Tally.PENDING ? "PENDING" : tally.name(),
        approvals,
        requirement.approvalsRequired());
  }

  /** The initiating principal withdraws a pending request. */
  public void cancel(HumanPrincipal caller, String approvalId) {
    tx.run(
        c -> {
          Map<String, Object> row = load(c, caller, approvalId, true);
          if (!"PENDING".equals(row.get("status"))) {
            throw new ControlRejectedException(ApprovalRejection.APPROVAL_CLOSED);
          }
          if (!caller.principal().value().equals(row.get("initiating_principal"))) {
            throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
          }
          Sql.update(
              c,
              "update fuzegate.approval_requests set status = 'CANCELLED',"
                  + " status_reason = 'REQUESTER_CANCELLED' where approval_id = ?",
              approvalId);
          ActionTransitions.move(
              c,
              (String) row.get("action_id"),
              "AWAITING_APPROVAL",
              "CANCELLED",
              "REQUESTER_CANCELLED");
          return null;
        });
  }

  /** Expires pending requests past their expiry, each into a denial of its action. */
  public int expireDue(int limit) {
    return tx.run(
        c -> {
          int expired = 0;
          for (Map<String, Object> row :
              Sql.rows(
                  c,
                  "select approval_id, action_id from fuzegate.approval_requests"
                      + " where status = 'PENDING' and expires_at <= now()"
                      + " order by expires_at limit ? for update skip locked",
                  limit)) {
            Sql.update(
                c,
                "update fuzegate.approval_requests set status = 'EXPIRED',"
                    + " status_reason = 'APPROVAL_EXPIRED' where approval_id = ?",
                row.get("approval_id"));
            ActionTransitions.move(
                c,
                (String) row.get("action_id"),
                "AWAITING_APPROVAL",
                "DENIED",
                "APPROVAL_EXPIRED");
            expired++;
          }
          return expired;
        });
  }

  private static boolean taskIsCurrent(Connection c, ApprovalEnvelope envelope)
      throws SQLException {
    return Sql.bool(
        c,
        "select fuzegate.task_is_current(?, ?, cast(? as integer), cast(? as bigint)) as current",
        envelope.identity().tenant().value(),
        envelope.task().taskId().value(),
        envelope.task().contractVersion(),
        envelope.state().taskLifecycleGeneration());
  }

  private static Map<String, Object> load(
      Connection c, HumanPrincipal caller, String approvalId, boolean lock) throws SQLException {
    return Sql.row(
            c,
            "select * from fuzegate.approval_requests where approval_id = ? and tenant_id = ?"
                + (lock ? " for update" : ""),
            approvalId,
            caller.tenant().value())
        .orElseThrow(() -> new ControlRejectedException(ApprovalRejection.NOT_FOUND));
  }

  private static List<ApprovalRules.Vote> votes(Connection c, String approvalId)
      throws SQLException {
    List<ApprovalRules.Vote> out = new ArrayList<>();
    for (Map<String, Object> v :
        Sql.rows(
            c,
            "select approver_id, decision from fuzegate.approval_votes where approval_id = ?"
                + " order by decided_at, approver_id",
            approvalId)) {
      out.add(
          new ApprovalRules.Vote(
              new PrincipalId((String) v.get("approver_id")),
              ApprovalRules.Decision.valueOf((String) v.get("decision"))));
    }
    return out;
  }

  static ApprovalPreview preview(Map<String, Object> row) {
    return ApprovalPreview.fromBody(
        StrictJsonParser.parseObject((byte[]) row.get("preview_body"), ParseLimits.TRUSTED_RECORD));
  }

  static ApprovalEnvelope envelope(Map<String, Object> row) {
    ApprovalEnvelope envelope =
        Contracts.parseTrusted(
            (byte[]) row.get("envelope_body"),
            ApprovalEnvelope.SCHEMA,
            ApprovalEnvelope::fromFields);
    if (!envelope.digest().value().equals(row.get("envelope_digest"))) {
      throw new IllegalStateException("stored approval envelope failed its digest check");
    }
    return envelope;
  }

  static ApprovalRequirement requirement(Map<String, Object> row, ApprovalPreview preview) {
    List<ConfirmationField> typed = new ArrayList<>();
    JsonValue listed =
        ((JsonObject) preview.body().get("approval").orElseThrow())
            .get("typed_confirmation")
            .orElseThrow();
    for (JsonValue item : ((JsonArray) listed).items()) {
      typed.add(ConfirmationField.valueOf(((JsonString) item).value()));
    }
    return new ApprovalRequirement(
        ApprovalTier.valueOf((String) row.get("tier")),
        ((Number) row.get("approvals_required")).intValue(),
        (Boolean) row.get("initiator_must_approve"),
        (Boolean) row.get("self_approval_allowed"),
        (Boolean) row.get("approver_role_required"),
        (Boolean) row.get("mfa_required"),
        typed);
  }

  private static Operation operation(String wire) {
    for (Operation op : Operation.values()) {
      if (op.wire().equals(wire)) {
        return op;
      }
    }
    throw new IllegalStateException("unknown operation");
  }

  private ApprovalView view(Connection c, Map<String, Object> row) throws SQLException {
    return ApprovalView.of(row, preview(row), votes(c, (String) row.get("approval_id")));
  }
}
