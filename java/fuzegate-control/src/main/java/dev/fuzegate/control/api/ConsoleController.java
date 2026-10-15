package dev.fuzegate.control.api;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.console.ConsoleSessions;
import dev.fuzegate.control.console.Coverage;
import dev.fuzegate.control.human.HumanAuthenticationException;
import dev.fuzegate.control.human.HumanDirectory;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.human.HumanRejection;
import dev.fuzegate.control.human.VerifiedHuman;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.AuthorityInvalidation;
import dev.fuzegate.control.task.TaskAdministration;
import dev.fuzegate.domain.approval.ApprovalRules;
import dev.fuzegate.domain.task.admin.TaskDraftProposal;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The console session gateway (Phase 13, ADR-0019): the backend of the TypeScript console, inside
 * the control service. It is not a proxy: every route calls the same Java services as the bearer
 * control API, with the same strict body specs, tenant scoping, roles, MFA, quorum, freshness and
 * typed confirmation.
 *
 * <ul>
 *   <li>A session starts from a verified OIDC token of a mapped human, posted once from the
 *       configured origin. The browser then holds only an opaque HttpOnly, Secure, SameSite=Strict
 *       {@code __Host-} cookie; the token is not kept by the browser or this gateway.
 *   <li>Every request re-resolves the identity mapping, so a disabled human loses access at once.
 *       Every state-changing request needs the configured {@code Origin} and the session's CSRF
 *       token in {@code X-FuzeGate-CSRF}; a cross-site fetch is refused outright.
 *   <li>A decision carries only APPROVE/DENY, the digest of the preview reviewed and the typed
 *       confirmation. The browser never submits preview content, so an edited page cannot change
 *       what is approved: a different digest is PREVIEW_CHANGED.
 *   <li>There is no override route: a hard deny has nothing to press. Kill and recovery are not
 *       here at all; they stay on the supervisor's independent admin route.
 * </ul>
 */
@RestController
class ConsoleController {

  static final String BASE = "/console/v1";
  static final String SESSION = BASE + "/session";
  static final String LOGOUT = SESSION + "/logout";
  static final String APPROVALS = BASE + "/approvals";
  static final String APPROVAL = APPROVALS + "/{approvalId}";
  static final String DECISION = APPROVAL + "/decision";
  static final String ACTIONS = BASE + "/actions";
  static final String ACTION = ACTIONS + "/{actionId}";
  static final String TASKS = BASE + "/tasks";
  static final String TASK = TASKS + "/{taskId}";
  static final String IMPACT = TASK + "/impact";
  static final String ACTIVATION_REVIEW = TASK + "/activation-review";
  static final String LIFECYCLE = TASK + "/lifecycle";
  static final String CHANGES = TASK + "/changes";
  static final String CHANGE = BASE + "/task-changes/{changeId}";
  static final String CHANGE_REVIEW = CHANGE + "/review";
  static final String PUBLICATION = CHANGE + "/publication";
  static final String TEMPLATES = BASE + "/task-templates";
  static final String DRAFTS = BASE + "/task-drafts";
  static final String CLARIFICATION = DRAFTS + "/{draftId}/clarification";
  static final String COVERAGE = BASE + "/coverage";
  static final String TENANT_CONTAINMENT = BASE + "/tenant-containment";

  static final String COOKIE = "__Host-fuzegate-console";
  static final String CSRF_HEADER = "X-FuzeGate-CSRF";

  private static final Logger LOG = LoggerFactory.getLogger(ConsoleController.class);

  private final ControlApi api;
  private final ConsoleGateway gateway;
  private final Clock clock;

  ConsoleController(ControlApi api, ConsoleGateway gateway, Clock clock) {
    this.api = api;
    this.gateway = gateway;
    this.clock = clock;
  }

  // ------------------------------------------------------------------------------------------
  // Session
  // ------------------------------------------------------------------------------------------

  /** Starts a session from a verified OIDC bearer token, posted from the console origin. */
  @PostMapping(SESSION)
  ResponseEntity<byte[]> login(HttpServletRequest request) throws IOException {
    Optional<ControlApi.Enabled> enabled = api.enabled();
    Optional<ConsoleGateway.Enabled> console = gateway.enabled();
    if (enabled.isEmpty() || console.isEmpty()) {
      return ControlController.error(HttpStatus.SERVICE_UNAVAILABLE, "CONSOLE_NOT_CONFIGURED");
    }
    byte[] body = ControlController.body(request);
    if (crossSite(request) || !console.get().origin().equals(request.getHeader("Origin"))) {
      return ControlController.error(HttpStatus.FORBIDDEN, "ORIGIN_REJECTED");
    }
    if (body.length > 0 && !"{}".equals(new String(body, StandardCharsets.UTF_8))) {
      return ControlController.error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
    }
    return ControlController.guarded(
        () -> {
          VerifiedHuman verified;
          HumanPrincipal caller;
          try {
            verified = enabled.get().humans().verify(bearer(request));
            caller = enabled.get().tx().run(c -> HumanDirectory.resolve(c, verified));
          } catch (HumanAuthenticationException e) {
            LOG.warn("console rejected a human identity: {}", e.rejection());
            return e.rejection() == HumanRejection.IDP_UNAVAILABLE
                ? ControlController.error(
                    HttpStatus.SERVICE_UNAVAILABLE, "IDENTITY_PROVIDER_UNAVAILABLE")
                : ControlController.error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
          }
          Optional<ConsoleSessions.Created> created;
          try {
            created = console.get().sessions().create(verified, clock.instant());
          } catch (ConsoleSessions.CapacityException e) {
            return ControlController.error(HttpStatus.SERVICE_UNAVAILABLE, "SESSION_CAPACITY");
          }
          if (created.isEmpty()) {
            return ControlController.error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
          }
          ConsoleSessions.Session session = created.get().session();
          long maxAge =
              Math.max(0, Duration.between(clock.instant(), session.expiresAt()).toSeconds());
          return ResponseEntity.ok()
              .header(HttpHeaders.SET_COOKIE, cookie(created.get().cookieValue(), maxAge))
              .contentType(MediaType.APPLICATION_JSON)
              .body(CanonicalJson.bytes(sessionJson(console.get(), caller, session)));
        });
  }

  /** The current session's identity and CSRF token (readable only by the same origin). */
  @GetMapping(SESSION)
  ResponseEntity<byte[]> whoami(HttpServletRequest request) {
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(sessionJson(console, caller, session)));
  }

  /** Ends the session. */
  @PostMapping(LOGOUT)
  ResponseEntity<byte[]> logout(HttpServletRequest request) {
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          console.sessions().destroy(cookieValue(request));
          return ResponseEntity.ok()
              .header(HttpHeaders.SET_COOKIE, cookie("", 0))
              .contentType(MediaType.APPLICATION_JSON)
              .body(CanonicalJson.bytes(JsonObject.builder().put("status", "ENDED").build()));
        });
  }

  // ------------------------------------------------------------------------------------------
  // Approvals
  // ------------------------------------------------------------------------------------------

  @GetMapping(APPROVALS)
  ResponseEntity<byte[]> approvals(HttpServletRequest request) {
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(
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
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(
                console
                    .reads()
                    .approval(
                        caller,
                        enabled.approvals().view(caller, ControlController.id(approvalId)))));
  }

  @PostMapping(DECISION)
  ResponseEntity<byte[]> decide(HttpServletRequest request, @PathVariable String approvalId)
      throws IOException {
    byte[] body = ControlController.body(request);
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          Fields f = ControlController.parse(body, ControlController.APPROVAL_DECISION);
          ApprovalService.DecisionResult result =
              enabled
                  .approvals()
                  .decide(
                      caller,
                      ControlController.id(approvalId),
                      f.enumValue("decision", ApprovalRules.Decision.class),
                      new Digest(f.string("preview_digest")),
                      ControlController.confirmation(f));
          return ControlController.ok(
              JsonObject.builder()
                  .put("status", result.status())
                  .put("approvals", result.approvals())
                  .put("approvals_required", result.required())
                  .build());
        });
  }

  // ------------------------------------------------------------------------------------------
  // Actions, coverage
  // ------------------------------------------------------------------------------------------

  @GetMapping(ACTIONS)
  ResponseEntity<byte[]> actions(
      HttpServletRequest request, @RequestParam(name = "state", required = false) String state) {
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(console.reads().actions(caller, Optional.ofNullable(state), 50)));
  }

  @GetMapping(ACTION)
  ResponseEntity<byte[]> action(HttpServletRequest request, @PathVariable String actionId) {
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(console.reads().action(caller, ControlController.id(actionId))));
  }

  @GetMapping(COVERAGE)
  ResponseEntity<byte[]> coverage(HttpServletRequest request) {
    return session(
        request,
        false,
        (enabled, console, caller, session) -> ControlController.ok(Coverage.json()));
  }

  // ------------------------------------------------------------------------------------------
  // Tenant containment (CTS-D1..D6, ADR-0019 note): a read-only report, never authority
  // ------------------------------------------------------------------------------------------

  /**
   * The session tenant's containment as one database observation. The tenant and principal come
   * only from the session's re-resolved mapping; any query parameter is refused (400). The database
   * re-checks the principal's role in the same statement: a principal without a qualifying role
   * gets 403 and no state. A source failure is a sanitized 503 without state. Every answer, success
   * or error, is {@code Cache-Control: no-store}. Kill and recovery stay on the supervisor's route.
   */
  @GetMapping(TENANT_CONTAINMENT)
  ResponseEntity<byte[]> tenantContainment(HttpServletRequest request) {
    if (request.getQueryString() != null) {
      return noStore(ControlController.error(HttpStatus.BAD_REQUEST, "MALFORMED_REQUEST"));
    }
    return noStore(
        session(
            request,
            false,
            (enabled, console, caller, session) -> {
              try {
                return ControlController.ok(console.reads().tenantContainment(caller));
              } catch (Transactions.StoreException | IllegalStateException e) {
                LOG.warn("tenant containment unavailable: {}", e.getClass().getSimpleName());
                return ControlController.error(
                    HttpStatus.SERVICE_UNAVAILABLE, "CONTAINMENT_UNAVAILABLE");
              }
            }));
  }

  private static ResponseEntity<byte[]> noStore(ResponseEntity<byte[]> response) {
    return ResponseEntity.status(response.getStatusCode())
        .headers(response.getHeaders())
        .header("Cache-Control", "no-store")
        .body(response.getBody());
  }

  // ------------------------------------------------------------------------------------------
  // Tasks
  // ------------------------------------------------------------------------------------------

  @GetMapping(TASKS)
  ResponseEntity<byte[]> tasks(HttpServletRequest request) {
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(console.reads().tasks(caller, 50)));
  }

  @GetMapping(TASK)
  ResponseEntity<byte[]> task(HttpServletRequest request, @PathVariable String taskId) {
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(console.reads().task(caller, ControlController.id(taskId))));
  }

  @GetMapping(TEMPLATES)
  ResponseEntity<byte[]> templates(HttpServletRequest request) {
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(console.reads().templates(caller)));
  }

  @GetMapping(IMPACT)
  ResponseEntity<byte[]> impact(HttpServletRequest request, @PathVariable String taskId) {
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(
                ControlController.impactJson(
                    enabled.tasks().impact(caller, ControlController.id(taskId)))));
  }

  @PostMapping(ACTIVATION_REVIEW)
  ResponseEntity<byte[]> reviewActivation(HttpServletRequest request, @PathVariable String taskId)
      throws IOException {
    byte[] body = ControlController.body(request);
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          Fields f = ControlController.parse(body, ControlController.TASK_REVIEW);
          return ControlController.ok(
              ControlController.reviewJson(
                  enabled
                      .tasks()
                      .reviewActivation(
                          caller,
                          ControlController.id(taskId),
                          new Digest(f.string("impact_digest")),
                          ControlController.confirmation(f),
                          f.enumValue("decision", ApprovalRules.Decision.class))));
        });
  }

  @PostMapping(LIFECYCLE)
  ResponseEntity<byte[]> lifecycle(HttpServletRequest request, @PathVariable String taskId)
      throws IOException {
    byte[] body = ControlController.body(request);
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          Fields f = ControlController.parse(body, ControlController.LIFECYCLE_CHANGE);
          TaskLifecycleState to = f.enumValue("to_state", TaskLifecycleState.class);
          AuthorityInvalidation.Report report =
              enabled
                  .tasks()
                  .transition(caller, ControlController.id(taskId), to, f.string("reason"));
          return ControlController.ok(
              JsonObject.builder()
                  .put("state", to.name())
                  .put("invalidation", ControlController.reportJson(report))
                  .put(
                      "residual", console.reads().task(caller, taskId).get("summary").orElseThrow())
                  .build());
        });
  }

  @PostMapping(CHANGES)
  ResponseEntity<byte[]> proposeChange(HttpServletRequest request, @PathVariable String taskId)
      throws IOException {
    byte[] body = ControlController.body(request);
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          Fields f = ControlController.parse(body, ControlController.CHANGE_PROPOSAL);
          TaskAdministration.ChangeResult result =
              enabled
                  .tasks()
                  .proposeChange(
                      caller,
                      ControlController.id(taskId),
                      f.object("proposed_contract", TaskContract::fromFields),
                      f.string("reason"));
          return ControlController.ok(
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
    return session(
        request,
        false,
        (enabled, console, caller, session) ->
            ControlController.ok(
                ControlController.impactJson(
                    enabled.tasks().changeImpact(caller, ControlController.id(changeId)))));
  }

  @PostMapping(CHANGE_REVIEW)
  ResponseEntity<byte[]> reviewChange(HttpServletRequest request, @PathVariable String changeId)
      throws IOException {
    byte[] body = ControlController.body(request);
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          Fields f = ControlController.parse(body, ControlController.TASK_REVIEW);
          return ControlController.ok(
              ControlController.reviewJson(
                  enabled
                      .tasks()
                      .reviewChange(
                          caller,
                          ControlController.id(changeId),
                          new Digest(f.string("impact_digest")),
                          ControlController.confirmation(f),
                          f.enumValue("decision", ApprovalRules.Decision.class))));
        });
  }

  @PostMapping(PUBLICATION)
  ResponseEntity<byte[]> publish(HttpServletRequest request, @PathVariable String changeId)
      throws IOException {
    byte[] body = ControlController.body(request);
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          if (body.length > 0) {
            return ControlController.error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
          }
          return ControlController.ok(
              ControlController.reviewJson(
                  enabled.tasks().publish(caller, ControlController.id(changeId))));
        });
  }

  /** A human-authored draft from an approved template; it carries no authority. */
  @PostMapping(DRAFTS)
  ResponseEntity<byte[]> draft(HttpServletRequest request) throws IOException {
    byte[] body = ControlController.body(request);
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          Fields f = ControlController.parse(body, ControlController.CLARIFY);
          return ControlController.ok(
              ControlController.draftJson(
                  enabled
                      .tasks()
                      .draft(caller, false, f.object("draft", TaskDraftProposal::fromFields))));
        });
  }

  @PostMapping(CLARIFICATION)
  ResponseEntity<byte[]> clarify(HttpServletRequest request, @PathVariable String draftId)
      throws IOException {
    byte[] body = ControlController.body(request);
    return session(
        request,
        true,
        (enabled, console, caller, session) -> {
          Fields f = ControlController.parse(body, ControlController.CLARIFY);
          return ControlController.ok(
              ControlController.draftJson(
                  enabled
                      .tasks()
                      .clarify(
                          caller,
                          ControlController.id(draftId),
                          f.object("draft", TaskDraftProposal::fromFields))));
        });
  }

  // ------------------------------------------------------------------------------------------
  // Plumbing
  // ------------------------------------------------------------------------------------------

  @FunctionalInterface
  interface SessionHandler {
    ResponseEntity<byte[]> handle(
        ControlApi.Enabled enabled,
        ConsoleGateway.Enabled console,
        HumanPrincipal caller,
        ConsoleSessions.Session session);
  }

  private ResponseEntity<byte[]> session(
      HttpServletRequest request, boolean mutating, SessionHandler handler) {
    Optional<ControlApi.Enabled> enabled = api.enabled();
    Optional<ConsoleGateway.Enabled> console = gateway.enabled();
    if (enabled.isEmpty() || console.isEmpty()) {
      return ControlController.error(HttpStatus.SERVICE_UNAVAILABLE, "CONSOLE_NOT_CONFIGURED");
    }
    if (crossSite(request)) {
      return ControlController.error(HttpStatus.FORBIDDEN, "ORIGIN_REJECTED");
    }
    String cookie = cookieValue(request);
    Optional<ConsoleSessions.Session> session =
        console.get().sessions().find(cookie, clock.instant());
    if (session.isEmpty()) {
      return ControlController.error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
    }
    if (mutating
        && (!console.get().origin().equals(request.getHeader("Origin"))
            || !session.get().csrfMatches(request.getHeader(CSRF_HEADER)))) {
      LOG.warn("console refused a state-changing request without origin and CSRF proof");
      return ControlController.error(HttpStatus.FORBIDDEN, "CSRF_REJECTED");
    }
    return ControlController.guarded(
        () -> {
          HumanPrincipal caller;
          try {
            caller = enabled.get().tx().run(c -> HumanDirectory.resolve(c, session.get().human()));
          } catch (HumanAuthenticationException e) {
            console.get().sessions().destroy(cookie);
            return ControlController.error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
          }
          return handler.handle(enabled.get(), console.get(), caller, session.get());
        });
  }

  private static JsonObject sessionJson(
      ConsoleGateway.Enabled console, HumanPrincipal caller, ConsoleSessions.Session session) {
    return JsonObject.builder()
        .put("tenant_id", caller.tenant().value())
        .put("principal_id", caller.principal().value())
        .put("mfa_assurance", caller.auth().mfa().name())
        .put("auth_time", Timestamps.format(truncate(caller.auth().authTime())))
        .put("expires_at", Timestamps.format(truncate(session.expiresAt())))
        .put("csrf_token", session.csrfToken())
        .put("roles", console.reads().roles(caller))
        .build();
  }

  private static Instant truncate(Instant instant) {
    return instant.truncatedTo(ChronoUnit.MILLIS);
  }

  /** A fetch the browser itself labels as cross-site is never served. */
  private static boolean crossSite(HttpServletRequest request) {
    return "cross-site".equals(request.getHeader("Sec-Fetch-Site"));
  }

  private static String cookie(String value, long maxAgeSeconds) {
    return COOKIE
        + "="
        + value
        + "; Path=/; Max-Age="
        + maxAgeSeconds
        + "; Secure; HttpOnly; SameSite=Strict";
  }

  private static String cookieValue(HttpServletRequest request) {
    Cookie[] cookies = request.getCookies();
    if (cookies == null) {
      return null;
    }
    String found = null;
    for (Cookie c : cookies) {
      if (COOKIE.equals(c.getName())) {
        if (found != null) {
          return null; // Two session cookies: ambiguous, so none.
        }
        found = c.getValue();
      }
    }
    return found;
  }

  private static String bearer(HttpServletRequest request) {
    String header = request.getHeader("Authorization");
    if (header == null || !header.startsWith("Bearer ")) {
      return "";
    }
    return header.substring("Bearer ".length()).strip();
  }
}
