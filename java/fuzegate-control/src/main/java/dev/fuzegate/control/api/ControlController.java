package dev.fuzegate.control.api;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.ApprovalView;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.control.human.HumanAuthenticationException;
import dev.fuzegate.control.human.HumanDirectory;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.human.HumanRejection;
import dev.fuzegate.control.human.VerifiedHuman;
import dev.fuzegate.control.release.DeclassificationService;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.AuthorityInvalidation;
import dev.fuzegate.control.task.TaskAdministration;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.approval.ApprovalRules;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.domain.task.admin.TaskDraftProposal;
import dev.fuzegate.domain.task.admin.TaskImpact;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.WorkflowTokens;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.time.Clock;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The control-plane API (ADR-0012). Humans authenticate with an OIDC bearer token from the
 * configured IdP; their tenant and principal come from the trusted identity mapping. Trusted
 * workflows use a pinned-key, body-bound, single-use service token. Every object is tenant-scoped
 * (another tenant's object is NOT_FOUND). Bodies are strictly parsed: unknown members are refused,
 * so no approval request can carry a hidden contract change. Responses never contain a grant,
 * signature, nonce or other bearer material, and there is no route that overrides a denial.
 */
@RestController
class ControlController {

  static final String BASE = "/control/v1";
  static final String APPROVALS = BASE + "/approvals";
  static final String APPROVAL = APPROVALS + "/{approvalId}";
  static final String DECISION = APPROVAL + "/decision";
  static final String CANCELLATION = APPROVAL + "/cancellation";
  static final String DRAFTS = BASE + "/task-drafts";
  static final String CLARIFICATION = DRAFTS + "/{draftId}/clarification";
  static final String IMPACT = BASE + "/tasks/{taskId}/impact";
  static final String ACTIVATION_REVIEW = BASE + "/tasks/{taskId}/activation-review";
  static final String LIFECYCLE = BASE + "/tasks/{taskId}/lifecycle";
  static final String CHANGES = BASE + "/tasks/{taskId}/changes";
  static final String CHANGE = BASE + "/task-changes/{changeId}";
  static final String CHANGE_REVIEW = CHANGE + "/review";
  static final String PUBLICATION = CHANGE + "/publication";
  static final String WORKFLOW_INSTANCES = BASE + "/workflow/task-instances";
  static final String DECLASSIFICATIONS = BASE + "/declassifications";
  static final String DECLASSIFICATION_REVOCATION =
      DECLASSIFICATIONS + "/{declassificationId}/revocation";

  private static final ObjectSpec DECLASSIFICATION =
      ObjectSpec.builder("Declassification", "Allow one typed reference to reach its subject.")
          .required("reference_id", Types.identifier(30, "Typed reference."))
          .required("reason", Types.reasonCode("Stable reason code."))
          .required("ttl_seconds", Types.integer(1, 86_400, "Lifetime (at most a day)."))
          .build();

  private static final Logger LOG = LoggerFactory.getLogger(ControlController.class);
  private static final Pattern ID =
      Pattern.compile("[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?");

  static final ObjectSpec APPROVAL_DECISION =
      ObjectSpec.builder("ApprovalDecision", "A human decision on one exact action.")
          .required("decision", Types.enumOf(ApprovalRules.Decision.class, "APPROVE or DENY."))
          .required("preview_digest", Types.digest("Digest of the preview the human reviewed."))
          .required(
              "confirmation",
              Types.map(
                  Types.enumOf(ConfirmationField.class, "Field."),
                  Types.text(200, "Typed value."),
                  5,
                  "Typed key fields."))
          .build();

  static final ObjectSpec TASK_REVIEW =
      ObjectSpec.builder("TaskReview", "A review of an activation, resumption or change.")
          .required("decision", Types.enumOf(ApprovalRules.Decision.class, "APPROVE or DENY."))
          .required("impact_digest", Types.digest("Digest of the impact the human reviewed."))
          .required(
              "confirmation",
              Types.map(
                  Types.enumOf(ConfirmationField.class, "Field."),
                  Types.text(200, "Typed value."),
                  5,
                  "Typed key fields."))
          .build();

  static final ObjectSpec DRAFT =
      ObjectSpec.builder("TaskDraftSubmission", "A proposed task (no authority).")
          .required("model_generated", Types.bool("Whether a model or agent produced it."))
          .required("draft", TaskDraftProposal.SCHEMA)
          .build();

  static final ObjectSpec CLARIFY =
      ObjectSpec.builder("TaskDraftClarification", "A human's clarified draft.")
          .required("draft", TaskDraftProposal.SCHEMA)
          .build();

  static final ObjectSpec LIFECYCLE_CHANGE =
      ObjectSpec.builder("TaskLifecycleChange", "Pause, revoke or complete a task.")
          .required(
              "to_state",
              Types.enumSubset(
                  "Target state.",
                  List.of(
                      TaskLifecycleState.PAUSED,
                      TaskLifecycleState.REVOKED,
                      TaskLifecycleState.COMPLETED)))
          .required("reason", Types.reasonCode("Stable reason code."))
          .build();

  static final ObjectSpec CHANGE_PROPOSAL =
      ObjectSpec.builder("TaskChangeProposal", "The next contract version of a task.")
          .required("proposed_contract", TaskContract.SCHEMA)
          .required("reason", Types.text(1_000, "Reason."))
          .build();

  private static final ObjectSpec WORKFLOW_INSTANCE =
      ObjectSpec.builder("WorkflowTaskInstance", "A trusted workflow's task instantiation.")
          .required(
              "idempotency_key",
              Types.identifier(
                  128,
                  "Caller-chosen key, unique per workflow and never reused for another request;"
                      + " a retry with the same key and request returns the original result."))
          .required("initiating_principal", Types.identifier("Principal the task acts for."))
          .required("draft", TaskDraftProposal.SCHEMA)
          .build();

  private final ControlApi api;
  private final Clock clock;

  ControlController(ControlApi api, Clock clock) {
    this.api = api;
    this.clock = clock;
  }

  // ------------------------------------------------------------------------------------------
  // Exact-action approvals
  // ------------------------------------------------------------------------------------------

  @GetMapping(APPROVALS)
  ResponseEntity<byte[]> queue(HttpServletRequest request) {
    return human(
        request,
        (enabled, caller) ->
            ok(
                JsonObject.builder()
                    .put(
                        "approvals",
                        new JsonArray(
                            enabled.approvals().queue(caller, 50).stream()
                                .map(v -> (JsonValue) v.json())
                                .toList()))
                    .build()));
  }

  @GetMapping(APPROVAL)
  ResponseEntity<byte[]> approval(HttpServletRequest request, @PathVariable String approvalId) {
    return human(
        request,
        (enabled, caller) -> {
          ApprovalView view = enabled.approvals().view(caller, id(approvalId));
          return ok(view.json());
        });
  }

  @PostMapping(DECISION)
  ResponseEntity<byte[]> decide(HttpServletRequest request, @PathVariable String approvalId)
      throws IOException {
    byte[] body = body(request);
    return human(
        request,
        (enabled, caller) -> {
          Fields f = parse(body, APPROVAL_DECISION);
          ApprovalService.DecisionResult result =
              enabled
                  .approvals()
                  .decide(
                      caller,
                      id(approvalId),
                      f.enumValue("decision", ApprovalRules.Decision.class),
                      new Digest(f.string("preview_digest")),
                      confirmation(f));
          return ok(
              JsonObject.builder()
                  .put("status", result.status())
                  .put("approvals", result.approvals())
                  .put("approvals_required", result.required())
                  .build());
        });
  }

  @PostMapping(CANCELLATION)
  ResponseEntity<byte[]> cancel(HttpServletRequest request, @PathVariable String approvalId) {
    return human(
        request,
        (enabled, caller) -> {
          enabled.approvals().cancel(caller, id(approvalId));
          return ok(JsonObject.builder().put("status", "CANCELLED").build());
        });
  }

  // ------------------------------------------------------------------------------------------
  // Task administration
  // ------------------------------------------------------------------------------------------

  @PostMapping(DRAFTS)
  ResponseEntity<byte[]> draft(HttpServletRequest request) throws IOException {
    byte[] body = body(request);
    return human(
        request,
        (enabled, caller) -> {
          Fields f = parse(body, DRAFT);
          return ok(
              draftJson(
                  enabled
                      .tasks()
                      .draft(
                          caller,
                          f.bool("model_generated"),
                          f.object("draft", TaskDraftProposal::fromFields))));
        });
  }

  @PostMapping(CLARIFICATION)
  ResponseEntity<byte[]> clarify(HttpServletRequest request, @PathVariable String draftId)
      throws IOException {
    byte[] body = body(request);
    return human(
        request,
        (enabled, caller) -> {
          Fields f = parse(body, CLARIFY);
          return ok(
              draftJson(
                  enabled
                      .tasks()
                      .clarify(
                          caller, id(draftId), f.object("draft", TaskDraftProposal::fromFields))));
        });
  }

  @GetMapping(IMPACT)
  ResponseEntity<byte[]> impact(HttpServletRequest request, @PathVariable String taskId) {
    return human(
        request, (enabled, caller) -> ok(impactJson(enabled.tasks().impact(caller, id(taskId)))));
  }

  @PostMapping(ACTIVATION_REVIEW)
  ResponseEntity<byte[]> reviewActivation(HttpServletRequest request, @PathVariable String taskId)
      throws IOException {
    byte[] body = body(request);
    return human(
        request,
        (enabled, caller) -> {
          Fields f = parse(body, TASK_REVIEW);
          return ok(
              reviewJson(
                  enabled
                      .tasks()
                      .reviewActivation(
                          caller,
                          id(taskId),
                          new Digest(f.string("impact_digest")),
                          confirmation(f),
                          f.enumValue("decision", ApprovalRules.Decision.class))));
        });
  }

  @PostMapping(LIFECYCLE)
  ResponseEntity<byte[]> lifecycle(HttpServletRequest request, @PathVariable String taskId)
      throws IOException {
    byte[] body = body(request);
    return human(
        request,
        (enabled, caller) -> {
          Fields f = parse(body, LIFECYCLE_CHANGE);
          TaskLifecycleState to = f.enumValue("to_state", TaskLifecycleState.class);
          AuthorityInvalidation.Report report =
              enabled.tasks().transition(caller, id(taskId), to, f.string("reason"));
          return ok(
              JsonObject.builder()
                  .put("state", to.name())
                  .put("invalidation", reportJson(report))
                  .build());
        });
  }

  @PostMapping(CHANGES)
  ResponseEntity<byte[]> proposeChange(HttpServletRequest request, @PathVariable String taskId)
      throws IOException {
    byte[] body = body(request);
    return human(
        request,
        (enabled, caller) -> {
          Fields f = parse(body, CHANGE_PROPOSAL);
          TaskAdministration.ChangeResult result =
              enabled
                  .tasks()
                  .proposeChange(
                      caller,
                      id(taskId),
                      f.object("proposed_contract", TaskContract::fromFields),
                      f.string("reason"));
          return ok(
              JsonObject.builder()
                  .put("change_id", result.changeId())
                  .put("status", result.status())
                  .put("change_class", result.changeClass())
                  .put("impact", result.impact().body())
                  .put("impact_digest", result.impact().digest().value())
                  .putIfPresent(
                      "invalidation", result.invalidation(), ControlController::reportJson)
                  .build());
        });
  }

  @GetMapping(CHANGE)
  ResponseEntity<byte[]> change(HttpServletRequest request, @PathVariable String changeId) {
    return human(
        request,
        (enabled, caller) -> ok(impactJson(enabled.tasks().changeImpact(caller, id(changeId)))));
  }

  @PostMapping(CHANGE_REVIEW)
  ResponseEntity<byte[]> reviewChange(HttpServletRequest request, @PathVariable String changeId)
      throws IOException {
    byte[] body = body(request);
    return human(
        request,
        (enabled, caller) -> {
          Fields f = parse(body, TASK_REVIEW);
          return ok(
              reviewJson(
                  enabled
                      .tasks()
                      .reviewChange(
                          caller,
                          id(changeId),
                          new Digest(f.string("impact_digest")),
                          confirmation(f),
                          f.enumValue("decision", ApprovalRules.Decision.class))));
        });
  }

  @PostMapping(PUBLICATION)
  ResponseEntity<byte[]> publish(HttpServletRequest request, @PathVariable String changeId) {
    return human(
        request,
        (enabled, caller) -> ok(reviewJson(enabled.tasks().publish(caller, id(changeId)))));
  }

  @PostMapping(WORKFLOW_INSTANCES)
  ResponseEntity<byte[]> instantiate(HttpServletRequest request) throws IOException {
    Optional<ControlApi.Enabled> enabled = api.enabled();
    if (enabled.isEmpty() || enabled.get().workflows().isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_NOT_CONFIGURED");
    }
    byte[] body = body(request);
    WorkflowTokens.Bound bound;
    try {
      ControlApi.Workflows workflows = enabled.get().workflows().get();
      bound =
          WorkflowTokens.verifyBound(workflows.verifier(), bearer(request), body, clock.instant());
    } catch (IdentityRejectedException e) {
      LOG.warn("control rejected a workflow identity: {}", e.rejection());
      return error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
    }
    // D-G3-01: single use is recorded and committed in the database before any business work.
    Optional<ResponseEntity<byte[]>> refused =
        TokenRefusals.consume(
            enabled.get().tokens(), bound.token(), TokenProfile.WORKFLOW_TYPE, "workflow");
    if (refused.isPresent()) {
      return refused.get();
    }
    WorkflowTokens.Workflow workflow = bound.workflow();
    return guarded(
        () -> {
          Fields f = parse(body, WORKFLOW_INSTANCE);
          TaskAdministration.WorkflowResult result =
              enabled
                  .get()
                  .tasks()
                  .instantiate(
                      new TaskAdministration.WorkflowCaller(
                          new TenantId(workflow.tenant()), workflow.workflowId()),
                      f.string("idempotency_key"),
                      new PrincipalId(f.string("initiating_principal")),
                      f.object("draft", TaskDraftProposal::fromFields));
          // "activated" says what THIS call did. A replay reports the original outcome and the
          // task's current state separately, never an old ACTIVE result as current authority.
          JsonObject.Builder json =
              JsonObject.builder()
                  .put("outcome", result.replayed() ? "ALREADY_CREATED" : "CREATED")
                  .put("draft", draftJson(result.draft()))
                  .put("activated", result.activated())
                  .put("activated_at_creation", result.activatedAtCreation());
          result
              .currentLifecycleState()
              .ifPresent(state -> json.put("current_lifecycle_state", state.name()));
          return ok(json.build());
        });
  }

  // ------------------------------------------------------------------------------------------
  // Declassification (Phase 12): a separate privileged, recorded operation
  // ------------------------------------------------------------------------------------------

  @PostMapping(DECLASSIFICATIONS)
  ResponseEntity<byte[]> declassify(HttpServletRequest request) throws IOException {
    byte[] body = body(request);
    return human(
        request,
        (enabled, caller) -> {
          Fields f = parse(body, DECLASSIFICATION);
          DeclassificationService.Recorded recorded =
              new DeclassificationService(enabled.tx())
                  .declassify(
                      caller,
                      f.string("reference_id"),
                      f.string("reason"),
                      java.time.Duration.ofSeconds(f.integer("ttl_seconds")));
          return ok(
              JsonObject.builder()
                  .put("declassification_id", recorded.id())
                  .put("reference_id", recorded.reference())
                  .put("recipient", recorded.recipient())
                  .put("expires_at", recorded.expiresAt().toString())
                  .build());
        });
  }

  @PostMapping(DECLASSIFICATION_REVOCATION)
  ResponseEntity<byte[]> revokeDeclassification(
      HttpServletRequest request, @PathVariable String declassificationId) {
    return human(
        request,
        (enabled, caller) ->
            ok(
                JsonObject.builder()
                    .put(
                        "status",
                        new DeclassificationService(enabled.tx())
                            .revoke(caller, id(declassificationId)))
                    .build()));
  }

  // ------------------------------------------------------------------------------------------
  // Plumbing
  // ------------------------------------------------------------------------------------------

  @FunctionalInterface
  interface HumanHandler {
    ResponseEntity<byte[]> handle(ControlApi.Enabled enabled, HumanPrincipal caller);
  }

  @FunctionalInterface
  interface Handler {
    ResponseEntity<byte[]> handle();
  }

  private ResponseEntity<byte[]> human(HttpServletRequest request, HumanHandler handler) {
    Optional<ControlApi.Enabled> enabled = api.enabled();
    if (enabled.isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_NOT_CONFIGURED");
    }
    return guarded(
        () -> {
          VerifiedHuman verified;
          HumanPrincipal caller;
          try {
            verified = enabled.get().humans().verify(bearer(request));
            caller = enabled.get().tx().run(c -> HumanDirectory.resolve(c, verified));
          } catch (HumanAuthenticationException e) {
            LOG.warn("control rejected a human identity: {}", e.rejection());
            return e.rejection() == HumanRejection.IDP_UNAVAILABLE
                ? error(HttpStatus.SERVICE_UNAVAILABLE, "IDENTITY_PROVIDER_UNAVAILABLE")
                : error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
          }
          return handler.handle(enabled.get(), caller);
        });
  }

  static ResponseEntity<byte[]> guarded(Handler handler) {
    try {
      return handler.handle();
    } catch (ControlRejectedException e) {
      return error(HttpStatus.valueOf(e.rejection().status()), e.rejection().name());
    } catch (ContractViolation e) {
      return error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
    } catch (Transactions.StoreException e) {
      LOG.warn("control store refused a request: SQLState {}", e.sqlState());
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
    }
  }

  static String id(String raw) {
    if (raw == null || !ID.matcher(raw).matches()) {
      throw new ControlRejectedException(ApprovalRejection.NOT_FOUND);
    }
    return raw;
  }

  static byte[] body(HttpServletRequest request) throws IOException {
    try (InputStream in = request.getInputStream()) {
      return in.readNBytes(ParseLimits.UNTRUSTED_INPUT.maxBytes() + 1);
    }
  }

  static Fields parse(byte[] body, ObjectSpec spec) {
    return Contracts.parse(body, ParseLimits.UNTRUSTED_INPUT, spec, f -> f);
  }

  static Map<ConfirmationField, String> confirmation(Fields f) {
    Map<ConfirmationField, String> out = new EnumMap<>(ConfirmationField.class);
    f.stringMap("confirmation").forEach((k, v) -> out.put(ConfirmationField.valueOf(k), v));
    return out;
  }

  private static String bearer(HttpServletRequest request) {
    String header = request.getHeader("Authorization");
    if (header == null || !header.startsWith("Bearer ")) {
      return "";
    }
    return header.substring("Bearer ".length()).strip();
  }

  static JsonObject draftJson(TaskAdministration.DraftResult result) {
    return JsonObject.builder()
        .put("draft_id", result.draftId())
        .put("status", result.status())
        .putArray("clarifications", result.clarifications(), JsonString::new)
        .putIfPresent("task_id", result.taskId(), JsonString::new)
        .build();
  }

  static JsonObject impactJson(TaskImpact impact) {
    return JsonObject.builder()
        .put("impact", impact.body())
        .put("impact_digest", impact.digest().value())
        .build();
  }

  static JsonObject reviewJson(TaskAdministration.ReviewResult result) {
    return JsonObject.builder()
        .put("status", result.status())
        .put("approvals", result.approvals())
        .put("reviews_required", result.required())
        .putIfPresent("invalidation", result.invalidation(), ControlController::reportJson)
        .build();
  }

  static JsonObject reportJson(AuthorityInvalidation.Report report) {
    return JsonObject.builder()
        .put("invalidated_approvals", report.invalidatedApprovals())
        .put("revoked_grants", report.revokedGrants())
        .put("claimed_attempts_not_undone", report.claimedAttempts())
        .put("unknown_reservations_still_held", report.unknownReservations())
        .build();
  }

  static ResponseEntity<byte[]> ok(JsonObject body) {
    return ResponseEntity.ok()
        .contentType(MediaType.APPLICATION_JSON)
        .body(CanonicalJson.bytes(body));
  }

  static ResponseEntity<byte[]> error(HttpStatus status, String code) {
    return ResponseEntity.status(status)
        .contentType(MediaType.APPLICATION_JSON)
        .body(CanonicalJson.bytes(JsonObject.builder().put("error", code).build()));
  }
}
