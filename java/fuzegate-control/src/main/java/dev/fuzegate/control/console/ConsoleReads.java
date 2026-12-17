package dev.fuzegate.control.console;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.control.approval.ApprovalView;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.store.Sql;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.domain.approval.ApprovalRejection;
import java.sql.Array;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Read-only views for the console (Phase 13, ADR-0019), from the control role's existing SELECT
 * grants only. Every query is scoped to the caller's mapped tenant: another tenant's object is
 * NOT_FOUND, exactly like an unknown one. Nothing here writes, and nothing here returns a grant,
 * signature, nonce, credential or typed-reference value. The console's hints ("stale", "may vote")
 * are advisory; the decision routes check everything again.
 */
public final class ConsoleReads {

  /** Action states a list may be filtered by. */
  public static final Set<String> ACTION_STATES =
      Set.of(
          "PROPOSED",
          "VALIDATED",
          "DENIED",
          "AWAITING_APPROVAL",
          "READY",
          "RESERVED",
          "INTENT_COMMITTED",
          "DISPATCHING",
          "SUCCEEDED",
          "FAILED_NO_EFFECT",
          "UNKNOWN",
          "CANCEL_REQUESTED",
          "CANCELLED",
          "RECONCILED");

  /** Label of the descriptive task objective: it grants nothing. */
  public static final String OBJECTIVE_LABEL = "DESCRIPTIVE_ONLY_NOT_AUTHORIZATION";

  private final Transactions tx;

  public ConsoleReads(Transactions tx) {
    this.tx = tx;
  }

  // ------------------------------------------------------------------------------------------
  // Identity
  // ------------------------------------------------------------------------------------------

  /** Version of the console tenant-containment summary (CTS-D4; console-only, not exported). */
  public static final String CONTAINMENT_SCHEMA = "fuzegate.console-tenant-containment.v1";

  private static final Set<String> KILL_STATES = Set.of("LIVE", "HALTED", "NO_RECORD");

  /**
   * The caller's tenant containment (CTS-D1..D6, ADR-0019 note), observed by ONE database
   * statement: {@code fuzegate.console_tenant_containment} re-checks, in that statement, that the
   * caller's re-resolved principal is ACTIVE in the caller's tenant with an unrevoked
   * ACTION_APPROVER, TASK_ACTIVATOR or TASK_CHANGE_REVIEWER role, and reads the kill state, the
   * executor's lease predicate at the current generation and whether the restore fence is up.
   * {@code observed_at} is that statement's start (its snapshot): a later change is not reflected.
   * It is tenant containment only, never authority to act; nothing here grants or changes anything.
   *
   * @throws ControlRejectedException NOT_AUTHORIZED when the principal holds no qualifying role (no
   *     state is returned by the database in that case)
   * @throws IllegalStateException on any unexpected observation (the caller answers 503)
   */
  public JsonObject tenantContainment(HumanPrincipal caller) {
    Map<String, Object> row =
        tx.run(
            c ->
                Sql.row(
                        c,
                        "select authorized, kill_state, lease_current, fence_blocks, observed_at"
                            + " from fuzegate.console_tenant_containment(?, ?)",
                        caller.tenant().value(),
                        caller.principal().value())
                    .orElseThrow(() -> new IllegalStateException("no containment observation")));
    if (!Boolean.TRUE.equals(row.get("authorized"))) {
      throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
    }
    if (!(row.get("kill_state") instanceof String state)
        || !KILL_STATES.contains(state)
        || !(row.get("lease_current") instanceof Boolean lease)
        || !(row.get("fence_blocks") instanceof Boolean fence)
        || row.get("observed_at") == null) {
      throw new IllegalStateException("unexpected containment observation");
    }
    boolean permits = "LIVE".equals(state) && lease && !fence;
    return JsonObject.builder()
        .put("schema_version", CONTAINMENT_SCHEMA)
        .put("tenant_id", caller.tenant().value())
        .put(
            "observed_at",
            Timestamps.format(
                Sql.instant(row.get("observed_at"))
                    .truncatedTo(java.time.temporal.ChronoUnit.MILLIS)))
        .put("kill_state", state)
        .put("lease_current_at_generation", lease)
        .put("restore_fence_blocks_actions", fence)
        .put("containment_permits_actions", permits)
        .put("scope", "TENANT_CONTAINMENT_ONLY")
        .build();
  }

  /** Control roles the caller currently holds (shown to the human; enforced elsewhere). */
  public JsonArray roles(HumanPrincipal caller) {
    return tx.run(
        c -> {
          List<JsonValue> out = new ArrayList<>();
          for (Map<String, Object> r :
              Sql.rows(
                  c,
                  "select role, operation from fuzegate.control_roles where tenant_id = ?"
                      + " and principal_id = ? and revoked_at is null order by role, operation",
                  caller.tenant().value(),
                  caller.principal().value())) {
            out.add(
                JsonObject.builder()
                    .put("role", (String) r.get("role"))
                    .put("operation", (String) r.get("operation"))
                    .build());
          }
          return new JsonArray(out);
        });
  }

  // ------------------------------------------------------------------------------------------
  // Approvals
  // ------------------------------------------------------------------------------------------

  /**
   * The approver's view of one request plus the console context: whether the preview is still
   * current (reapproval needed otherwise), the task's current state, the request that replaced a
   * superseded one, and advisory hints about the caller.
   */
  public JsonObject approval(HumanPrincipal caller, ApprovalView view) {
    JsonObject read = ordinaryApproval(caller, view);
    // LUW-P1: the advisory notice of other unresolved same-target refunds, observed in its own
    // transaction AFTER the ordinary read (it never fails it) and outside the digest-bound preview.
    JsonObject.Builder out = JsonObject.builder();
    read.members().forEach(out::put);
    out.put("prior_refund_notice", PriorRefundNotice.observe(tx, caller, view.approvalId()));
    return out.build();
  }

  private JsonObject ordinaryApproval(HumanPrincipal caller, ApprovalView view) {
    return tx.run(
        c -> {
          Map<String, Object> row =
              Sql.row(
                      c,
                      "select approval_id, action_id, status, status_reason, task_id,"
                          + " contract_version, lifecycle_generation, initiating_principal,"
                          + " operation, now() >= expires_at as expired"
                          + " from fuzegate.approval_requests where approval_id = ?"
                          + " and tenant_id = ?",
                      view.approvalId(),
                      caller.tenant().value())
                  .orElseThrow(() -> new ControlRejectedException(ApprovalRejection.NOT_FOUND));
          boolean taskCurrent =
              Sql.bool(
                  c,
                  "select fuzegate.task_is_current(?, ?, cast(? as integer), cast(? as bigint))"
                      + " as current",
                  caller.tenant().value(),
                  row.get("task_id"),
                  row.get("contract_version"),
                  row.get("lifecycle_generation"));
          String status = (String) row.get("status");
          boolean expired = Boolean.TRUE.equals(row.get("expired"));
          Optional<String> staleReason = Optional.empty();
          if ("INVALIDATED".equals(status)) {
            staleReason = Optional.ofNullable((String) row.get("status_reason"));
          } else if ("EXPIRED".equals(status) || ("PENDING".equals(status) && expired)) {
            staleReason = Optional.of("APPROVAL_EXPIRED");
          } else if ("PENDING".equals(status) && !taskCurrent) {
            staleReason = Optional.of("TASK_CHANGED");
          }
          Optional<String> replacement =
              Sql.row(
                      c,
                      "select approval_id from fuzegate.approval_requests where action_id = ?"
                          + " and tenant_id = ? and status = 'PENDING' and approval_id <> ?"
                          + " order by created_at desc limit 1",
                      row.get("action_id"),
                      caller.tenant().value(),
                      view.approvalId())
                  .map(r -> (String) r.get("approval_id"));
          boolean role =
              Sql.bool(
                  c,
                  "select fuzegate.holds_control_role(?, ?, 'ACTION_APPROVER', ?) as held",
                  caller.tenant().value(),
                  caller.principal().value(),
                  row.get("operation"));
          boolean voted =
              Sql.count(
                      c,
                      "select count(*) from fuzegate.approval_votes where approval_id = ?"
                          + " and approver_id = ?",
                      view.approvalId(),
                      caller.principal().value())
                  > 0;
          JsonObject.Builder freshness =
              JsonObject.builder()
                  .put("task_current", taskCurrent)
                  .put("expired", expired || "EXPIRED".equals(status))
                  .put("reapproval_required", staleReason.isPresent())
                  .putIfPresent("stale_reason", staleReason, JsonString::new)
                  .putIfPresent("replaced_by", replacement, JsonString::new);
          return JsonObject.builder()
              .put("approval", view.json())
              .put("action_id", (String) row.get("action_id"))
              .put("freshness", freshness.build())
              .put("task", taskSummary(c, caller, (String) row.get("task_id")))
              .put(
                  "caller_hints",
                  JsonObject.builder()
                      .put("advisory_only", true)
                      .put("holds_approver_role", role)
                      .put("mfa_present", caller.auth().mfa().present())
                      .put("mfa_assurance", caller.auth().mfa().name())
                      .put("already_voted", voted)
                      .put(
                          "is_initiator",
                          caller.principal().value().equals(row.get("initiating_principal")))
                      .build())
              .build();
        });
  }

  // ------------------------------------------------------------------------------------------
  // Actions
  // ------------------------------------------------------------------------------------------

  /** Recent actions of the caller's tenant, newest first, optionally of one state. */
  public JsonObject actions(HumanPrincipal caller, Optional<String> state, int limit) {
    if (state.isPresent() && !ACTION_STATES.contains(state.get())) {
      throw new ControlRejectedException(ApprovalRejection.NOT_FOUND);
    }
    return tx.run(
        c -> {
          List<Map<String, Object>> rows =
              state.isPresent()
                  ? Sql.rows(
                      c,
                      "select action_id, operation, state, release_status, task_id, updated_at"
                          + " from fuzegate.actions where tenant_id = ? and state = ?"
                          + " order by updated_at desc, action_id limit ?",
                      caller.tenant().value(),
                      state.get(),
                      clamp(limit))
                  : Sql.rows(
                      c,
                      "select action_id, operation, state, release_status, task_id, updated_at"
                          + " from fuzegate.actions where tenant_id = ?"
                          + " order by updated_at desc, action_id limit ?",
                      caller.tenant().value(),
                      clamp(limit));
          List<JsonValue> out = new ArrayList<>();
          for (Map<String, Object> r : rows) {
            out.add(actionSummary(r));
          }
          return JsonObject.builder().put("actions", new JsonArray(out)).build();
        });
  }

  /**
   * One action: its durable state, timeline, reservation (budget), recorded effect, approvals with
   * their policy reference, execution attempts and digest references for evidence verification.
   */
  public JsonObject action(HumanPrincipal caller, String actionId) {
    return tx.run(
        c -> {
          Map<String, Object> a =
              Sql.row(
                      c,
                      "select action_id, operation, state, release_status, task_id,"
                          + " contract_version, contract_digest, lifecycle_generation,"
                          + " action_digest, request_digest, created_at, updated_at"
                          + " from fuzegate.actions where action_id = ? and tenant_id = ?",
                      actionId,
                      caller.tenant().value())
                  .orElseThrow(() -> new ControlRejectedException(ApprovalRejection.NOT_FOUND));
          String tenant = caller.tenant().value();
          List<JsonValue> timeline = new ArrayList<>();
          for (Map<String, Object> h :
              Sql.rows(
                  c,
                  "select seq, from_state, to_state, actor, reason_code, occurred_at"
                      + " from fuzegate.action_state_history where action_id = ? order by seq",
                  actionId)) {
            timeline.add(
                JsonObject.builder()
                    .put("seq", ((Number) h.get("seq")).longValue())
                    .put("from_state", (String) h.get("from_state"))
                    .put("to_state", (String) h.get("to_state"))
                    .put("actor", (String) h.get("actor"))
                    .put("reason_code", (String) h.get("reason_code"))
                    .put("occurred_at", time(h.get("occurred_at")))
                    .build());
          }
          JsonObject.Builder out =
              JsonObject.builder()
                  .put("action_id", actionId)
                  .put("operation", (String) a.get("operation"))
                  .put("state", (String) a.get("state"))
                  .put("release_status", (String) a.get("release_status"))
                  .put("hard_denied", "DENIED".equals(a.get("state")))
                  .put("override_available", false)
                  .put("created_at", time(a.get("created_at")))
                  .put("updated_at", time(a.get("updated_at")))
                  .put("timeline", new JsonArray(timeline));
          if (a.get("task_id") instanceof String task) {
            out.put(
                "task_binding",
                JsonObject.builder()
                    .put("task_id", task)
                    .put("contract_version", ((Number) a.get("contract_version")).longValue())
                    .put("contract_digest", (String) a.get("contract_digest"))
                    .put(
                        "lifecycle_generation",
                        ((Number) a.get("lifecycle_generation")).longValue())
                    .build());
            out.put("task", taskSummary(c, caller, task));
          }
          Sql.row(
                  c,
                  "select reservation_id, state, expires_at, canonical_body"
                      + " from fuzegate.reservations where action_id = ? and tenant_id = ?",
                  actionId,
                  tenant)
              .ifPresent(
                  r ->
                      out.put(
                          "reservation",
                          JsonObject.builder()
                              .put("reservation_id", (String) r.get("reservation_id"))
                              .put("state", (String) r.get("state"))
                              .put("expires_at", time(r.get("expires_at")))
                              .put("body", record(r.get("canonical_body")))
                              .build()));
          Sql.row(
                  c,
                  "select effect_class, status, amount_minor, currency, records, irreversible,"
                      + " destination_id, recorded_at, resolved_at"
                      + " from fuzegate.side_effect_ledger where action_id = ? and tenant_id = ?",
                  actionId,
                  tenant)
              .ifPresent(
                  e -> {
                    JsonObject.Builder effect =
                        JsonObject.builder()
                            .put("effect_class", (String) e.get("effect_class"))
                            .put("status", (String) e.get("status"))
                            .put("records", ((Number) e.get("records")).longValue())
                            .put("irreversible", (Boolean) e.get("irreversible"))
                            .put("recorded_at", time(e.get("recorded_at")));
                    if (e.get("amount_minor") instanceof Number n) {
                      effect.put(
                          "amount",
                          JsonObject.builder()
                              .put("minor_units", n.longValue())
                              .put("currency", (String) e.get("currency"))
                              .build());
                    }
                    if (e.get("destination_id") instanceof String d) {
                      effect.put("destination_id", d);
                    }
                    if (e.get("resolved_at") != null) {
                      effect.put("resolved_at", time(e.get("resolved_at")));
                    }
                    out.put("effect", effect.build());
                  });
          List<JsonValue> approvals = new ArrayList<>();
          List<JsonValue> evidence = new ArrayList<>();
          evidence.add(ref("REQUEST", (String) a.get("request_digest")));
          if (a.get("action_digest") instanceof String d) {
            evidence.add(ref("ACTION", d));
          }
          if (a.get("contract_digest") instanceof String d) {
            evidence.add(ref("TASK_CONTRACT", d));
          }
          JsonValue policy = null;
          for (Map<String, Object> p :
              Sql.rows(
                  c,
                  "select approval_id, status, status_reason, tier, approvals_required,"
                      + " preview_digest, envelope_digest, created_at, expires_at, preview_body"
                      + " from fuzegate.approval_requests where action_id = ? and tenant_id = ?"
                      + " order by created_at, approval_id",
                  actionId,
                  tenant)) {
            approvals.add(
                JsonObject.builder()
                    .put("approval_id", (String) p.get("approval_id"))
                    .put("status", (String) p.get("status"))
                    .putIfPresent(
                        "status_reason",
                        Optional.ofNullable((String) p.get("status_reason")),
                        JsonString::new)
                    .put("tier", (String) p.get("tier"))
                    .put("approvals_required", ((Number) p.get("approvals_required")).longValue())
                    .put("created_at", time(p.get("created_at")))
                    .put("expires_at", time(p.get("expires_at")))
                    .build());
            evidence.add(ref("APPROVAL_PREVIEW", (String) p.get("preview_digest")));
            evidence.add(ref("APPROVAL_ENVELOPE", (String) p.get("envelope_digest")));
            policy = record(p.get("preview_body")).get("policy").orElse(policy);
          }
          out.put("approvals", new JsonArray(approvals));
          if (policy != null) {
            out.put("policy", policy);
          }
          List<JsonValue> attempts = new ArrayList<>();
          for (Map<String, Object> t :
              Sql.rows(
                  c,
                  "select attempt_number, executor_id, envelope_digest, claimed_at"
                      + " from fuzegate.execution_attempts where action_id = ? and tenant_id = ?"
                      + " order by attempt_number",
                  actionId,
                  tenant)) {
            attempts.add(
                JsonObject.builder()
                    .put("attempt_number", ((Number) t.get("attempt_number")).longValue())
                    .put("executor_id", (String) t.get("executor_id"))
                    .put("claimed_at", time(t.get("claimed_at")))
                    .build());
            evidence.add(ref("EXECUTION_ENVELOPE", (String) t.get("envelope_digest")));
          }
          out.put("attempts", new JsonArray(attempts));
          out.put(
              "evidence",
              JsonObject.builder()
                  .put(
                      "note",
                      "Digest references only; verify them with the independent evidence"
                          + " verifier (Phase 14). The console is not evidence.")
                  .put("references", new JsonArray(evidence))
                  .build());
          return out.build();
        });
  }

  // ------------------------------------------------------------------------------------------
  // Tasks
  // ------------------------------------------------------------------------------------------

  /** The caller's tenant's tasks, newest change first. */
  public JsonObject tasks(HumanPrincipal caller, int limit) {
    return tx.run(
        c -> {
          List<JsonValue> out = new ArrayList<>();
          for (Map<String, Object> r :
              Sql.rows(
                  c,
                  "select t.task_id, t.lifecycle_state, t.lifecycle_generation,"
                      + " t.current_contract_version, v.environment, t.updated_at,"
                      + " s.unknown, s.in_flight, s.holds, s.reconciliation_status"
                      + " from fuzegate.tasks t join fuzegate.task_contract_versions v"
                      + " on v.task_id = t.task_id and v.contract_version ="
                      + " t.current_contract_version and v.tenant_id = t.tenant_id"
                      + " join fuzegate.task_execution_status s on s.task_id = t.task_id"
                      + " and s.tenant_id = t.tenant_id"
                      + " where t.tenant_id = ? order by t.updated_at desc, t.task_id limit ?",
                  caller.tenant().value(),
                  clamp(limit))) {
            out.add(
                JsonObject.builder()
                    .put("task_id", (String) r.get("task_id"))
                    .put("lifecycle_state", (String) r.get("lifecycle_state"))
                    .put(
                        "lifecycle_generation",
                        ((Number) r.get("lifecycle_generation")).longValue())
                    .put(
                        "contract_version",
                        ((Number) r.get("current_contract_version")).longValue())
                    .put("environment", (String) r.get("environment"))
                    .put("updated_at", time(r.get("updated_at")))
                    .put("unknown_effects", ((Number) r.get("unknown")).longValue())
                    .put("in_flight", ((Number) r.get("in_flight")).longValue())
                    .put("held_reservations", ((Number) r.get("holds")).longValue())
                    .put("reconciliation_status", (String) r.get("reconciliation_status"))
                    .build());
          }
          List<JsonValue> drafts = new ArrayList<>();
          for (Map<String, Object> d :
              Sql.rows(
                  c,
                  "select draft_id, author_type, status, clarifications, revision, updated_at"
                      + " from fuzegate.task_drafts where tenant_id = ?"
                      + " and status in ('NEEDS_CLARIFICATION', 'COMPLETE')"
                      + " order by updated_at desc, draft_id limit ?",
                  caller.tenant().value(),
                  clamp(limit))) {
            drafts.add(
                JsonObject.builder()
                    .put("draft_id", (String) d.get("draft_id"))
                    .put("author_type", (String) d.get("author_type"))
                    .put("status", (String) d.get("status"))
                    .put("revision", ((Number) d.get("revision")).longValue())
                    .put("clarifications", strings(d.get("clarifications")))
                    .put("updated_at", time(d.get("updated_at")))
                    .build());
          }
          return JsonObject.builder()
              .put("tasks", new JsonArray(out))
              .put("drafts", new JsonArray(drafts))
              .build();
        });
  }

  /**
   * One task: the current contract version (every field, the objective labelled descriptive),
   * lifecycle state and generation, version history, lifecycle events, execution status with
   * residual and UNKNOWN effects, change requests and its actions.
   */
  public JsonObject task(HumanPrincipal caller, String taskId) {
    return tx.run(
        c -> {
          String tenant = caller.tenant().value();
          Map<String, Object> t =
              Sql.row(
                      c,
                      "select t.task_id, t.root_task_id, t.lifecycle_state,"
                          + " t.lifecycle_generation, t.current_contract_version, t.updated_at,"
                          + " v.canonical_body, v.contract_digest"
                          + " from fuzegate.tasks t join fuzegate.task_contract_versions v"
                          + " on v.task_id = t.task_id and v.tenant_id = t.tenant_id"
                          + " and v.contract_version = t.current_contract_version"
                          + " where t.task_id = ? and t.tenant_id = ?",
                      taskId,
                      tenant)
                  .orElseThrow(() -> new ControlRejectedException(ApprovalRejection.NOT_FOUND));
          List<JsonValue> versions = new ArrayList<>();
          for (Map<String, Object> v :
              Sql.rows(
                  c,
                  "select contract_version, contract_digest, created_at"
                      + " from fuzegate.task_contract_versions where task_id = ? and tenant_id = ?"
                      + " order by contract_version",
                  taskId,
                  tenant)) {
            versions.add(
                JsonObject.builder()
                    .put("contract_version", ((Number) v.get("contract_version")).longValue())
                    .put("contract_digest", (String) v.get("contract_digest"))
                    .put("created_at", time(v.get("created_at")))
                    .build());
          }
          List<JsonValue> events = new ArrayList<>();
          for (Map<String, Object> e :
              Sql.rows(
                  c,
                  "select from_state, to_state, from_generation, to_generation, actor_type,"
                      + " actor_id, reason_code, evidence_ref, occurred_at"
                      + " from fuzegate.task_lifecycle_events where task_id = ? and tenant_id = ?"
                      + " order by to_generation",
                  taskId,
                  tenant)) {
            events.add(
                JsonObject.builder()
                    .putIfPresent(
                        "from_state",
                        Optional.ofNullable((String) e.get("from_state")),
                        JsonString::new)
                    .put("to_state", (String) e.get("to_state"))
                    .put("to_generation", ((Number) e.get("to_generation")).longValue())
                    .put("actor_type", (String) e.get("actor_type"))
                    .putIfPresent(
                        "actor_id",
                        Optional.ofNullable((String) e.get("actor_id")),
                        JsonString::new)
                    .put("reason_code", (String) e.get("reason_code"))
                    .putIfPresent(
                        "evidence_ref",
                        Optional.ofNullable((String) e.get("evidence_ref")),
                        JsonString::new)
                    .put("occurred_at", time(e.get("occurred_at")))
                    .build());
          }
          List<JsonValue> changes = new ArrayList<>();
          for (Map<String, Object> ch :
              Sql.rows(
                  c,
                  "select change_id, status, base_contract_version, proposed_contract_digest,"
                      + " requested_by_type, created_at from fuzegate.task_change_requests"
                      + " where task_id = ? and tenant_id = ? order by created_at desc limit 20",
                  taskId,
                  tenant)) {
            changes.add(
                JsonObject.builder()
                    .put("change_id", (String) ch.get("change_id"))
                    .put("status", (String) ch.get("status"))
                    .put(
                        "base_contract_version",
                        ((Number) ch.get("base_contract_version")).longValue())
                    .put("proposed_contract_digest", (String) ch.get("proposed_contract_digest"))
                    .put("requested_by_type", (String) ch.get("requested_by_type"))
                    .put("created_at", time(ch.get("created_at")))
                    .build());
          }
          List<JsonValue> actions = new ArrayList<>();
          for (Map<String, Object> r :
              Sql.rows(
                  c,
                  "select action_id, operation, state, release_status, task_id, updated_at"
                      + " from fuzegate.actions where task_id = ? and tenant_id = ?"
                      + " order by updated_at desc, action_id limit 50",
                  taskId,
                  tenant)) {
            actions.add(actionSummary(r));
          }
          return JsonObject.builder()
              .put("summary", taskSummary(c, caller, taskId))
              .put("root_task_id", (String) t.get("root_task_id"))
              .put("contract", record(t.get("canonical_body")))
              .put("objective_label", OBJECTIVE_LABEL)
              .put("versions", new JsonArray(versions))
              .put("lifecycle_events", new JsonArray(events))
              .put("change_requests", new JsonArray(changes))
              .put("actions", new JsonArray(actions))
              .build();
        });
  }

  /** Reviewed (not retired) task templates of the caller's tenant, latest version first. */
  public JsonObject templates(HumanPrincipal caller) {
    return tx.run(
        c -> {
          List<JsonValue> out = new ArrayList<>();
          for (Map<String, Object> r :
              Sql.rows(
                  c,
                  "select template_id, template_version, template_digest, canonical_body,"
                      + " reviewed_by, reviewed_at from fuzegate.task_templates"
                      + " where tenant_id = ? and status = 'REVIEWED'"
                      + " order by template_id, template_version desc",
                  caller.tenant().value())) {
            out.add(
                JsonObject.builder()
                    .put("template_id", (String) r.get("template_id"))
                    .put("template_version", ((Number) r.get("template_version")).longValue())
                    .put("template_digest", (String) r.get("template_digest"))
                    .put("reviewed_by", (String) r.get("reviewed_by"))
                    .put("reviewed_at", time(r.get("reviewed_at")))
                    .put("body", record(r.get("canonical_body")))
                    .build());
          }
          return JsonObject.builder().put("templates", new JsonArray(out)).build();
        });
  }

  // ------------------------------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------------------------------

  private static JsonObject taskSummary(Connection c, HumanPrincipal caller, String taskId)
      throws SQLException {
    Optional<Map<String, Object>> s =
        Sql.row(
            c,
            "select task_id, lifecycle_state, lifecycle_generation, current_contract_version,"
                + " accepts_new_effects, queued, committed_unsent, in_flight, unknown,"
                + " established, holds, reconciliation_status"
                + " from fuzegate.task_execution_status where task_id = ? and tenant_id = ?",
            taskId,
            caller.tenant().value());
    if (s.isEmpty()) {
      return JsonObject.builder().put("task_id", taskId).put("available", false).build();
    }
    Map<String, Object> r = s.get();
    return JsonObject.builder()
        .put("task_id", taskId)
        .put("available", true)
        .put("lifecycle_state", (String) r.get("lifecycle_state"))
        .put("lifecycle_generation", ((Number) r.get("lifecycle_generation")).longValue())
        .put("contract_version", ((Number) r.get("current_contract_version")).longValue())
        .put("accepts_new_effects", (Boolean) r.get("accepts_new_effects"))
        .put("queued", ((Number) r.get("queued")).longValue())
        .put("committed_unsent", ((Number) r.get("committed_unsent")).longValue())
        .put("in_flight", ((Number) r.get("in_flight")).longValue())
        .put("unknown", ((Number) r.get("unknown")).longValue())
        .put("established", ((Number) r.get("established")).longValue())
        .put("held_reservations", ((Number) r.get("holds")).longValue())
        .put("reconciliation_status", (String) r.get("reconciliation_status"))
        .put("budget", taskBudget(c, caller.tenant().value(), taskId))
        .build();
  }

  /** Version of the console task-budget observation (console-only, not exported). */
  public static final String BUDGET_SCHEMA = "fuzegate.console-task-budget.v1";

  /**
   * How much of the task's cumulative ceilings its recorded effects use, from the side-effect
   * ledger (the control role's existing SELECT grant): money, durable effects and irreversible
   * effects, across every contract version, run and retry of the task. The ledger row moves in the
   * same trigger as the task's budget accounts (RESERVED and UNKNOWN are held, CONFIRMED is
   * consumed, NONE is released), so these are the quantities the reservation check charges. It is
   * one statement's observation and advisory only: it authorizes, blocks and reserves nothing, the
   * broker's reservation decides, and a company budget policy may set a lower limit than the task
   * ceiling. Money is the reserved bound of each effect (the measured amount can only be lower).
   * The ceilings are those of the task's current contract version.
   */
  private static JsonObject taskBudget(Connection c, String tenant, String taskId)
      throws SQLException {
    JsonObject.Builder out =
        JsonObject.builder()
            .put("schema_version", BUDGET_SCHEMA)
            .put("basis", "SIDE_EFFECT_LEDGER")
            .put("advisory_only", true);
    Sql.row(
            c,
            "select v.contract_version, v.canonical_body from fuzegate.tasks t"
                + " join fuzegate.task_contract_versions v on v.task_id = t.task_id"
                + " and v.tenant_id = t.tenant_id"
                + " and v.contract_version = t.current_contract_version"
                + " where t.task_id = ? and t.tenant_id = ?",
            taskId,
            tenant)
        .ifPresent(
            v -> {
              out.put("contract_version", ((Number) v.get("contract_version")).longValue());
              record(v.get("canonical_body"))
                  .get("ceilings")
                  .ifPresent(ceilings -> out.put("ceilings", ceilings));
            });
    long confirmed = 0;
    long held = 0;
    long unknown = 0;
    long released = 0;
    long irreversibleConfirmed = 0;
    long irreversibleHeld = 0;
    String observedAt = null;
    List<JsonValue> money = new ArrayList<>();
    for (Map<String, Object> r :
        Sql.rows(
            c,
            "select currency, statement_timestamp() as observed_at,"
                + " count(*) filter (where status = 'CONFIRMED') as confirmed,"
                + " count(*) filter (where status in ('RESERVED', 'UNKNOWN')) as held,"
                + " count(*) filter (where status = 'UNKNOWN') as unknown,"
                + " count(*) filter (where status = 'NONE') as released,"
                + " count(*) filter (where irreversible and status = 'CONFIRMED')"
                + " as irreversible_confirmed,"
                + " count(*) filter (where irreversible and status in ('RESERVED', 'UNKNOWN'))"
                + " as irreversible_held,"
                + " coalesce(sum(amount_minor) filter (where status = 'CONFIRMED'), 0)"
                + " as confirmed_minor,"
                + " coalesce(sum(amount_minor) filter (where status in ('RESERVED', 'UNKNOWN')),"
                + " 0) as held_minor,"
                + " coalesce(sum(amount_minor) filter (where status = 'UNKNOWN'), 0)"
                + " as unknown_minor"
                + " from fuzegate.side_effect_ledger where tenant_id = ? and task_id = ?"
                + " group by currency order by currency nulls last",
            tenant,
            taskId)) {
      observedAt = time(r.get("observed_at"));
      confirmed += ((Number) r.get("confirmed")).longValue();
      held += ((Number) r.get("held")).longValue();
      unknown += ((Number) r.get("unknown")).longValue();
      released += ((Number) r.get("released")).longValue();
      irreversibleConfirmed += ((Number) r.get("irreversible_confirmed")).longValue();
      irreversibleHeld += ((Number) r.get("irreversible_held")).longValue();
      if (r.get("currency") instanceof String currency) {
        money.add(
            JsonObject.builder()
                .put("currency", currency)
                .put("confirmed_minor", ((Number) r.get("confirmed_minor")).longValue())
                .put("held_minor", ((Number) r.get("held_minor")).longValue())
                .put("unknown_minor", ((Number) r.get("unknown_minor")).longValue())
                .build());
      }
    }
    if (observedAt == null) {
      observedAt = time(Sql.row(c, "select statement_timestamp() as at").orElseThrow().get("at"));
    }
    return out.put("observed_at", observedAt)
        .put("money", new JsonArray(money))
        .put(
            "effects",
            JsonObject.builder()
                .put("confirmed", confirmed)
                .put("held", held)
                .put("unknown", unknown)
                .put("released", released)
                .build())
        .put(
            "irreversible_effects",
            JsonObject.builder()
                .put("confirmed", irreversibleConfirmed)
                .put("held", irreversibleHeld)
                .build())
        .build();
  }

  private static JsonObject actionSummary(Map<String, Object> r) {
    return JsonObject.builder()
        .put("action_id", (String) r.get("action_id"))
        .put("operation", (String) r.get("operation"))
        .put("state", (String) r.get("state"))
        .put("release_status", (String) r.get("release_status"))
        .putIfPresent("task_id", Optional.ofNullable((String) r.get("task_id")), JsonString::new)
        .put("updated_at", time(r.get("updated_at")))
        .build();
  }

  private static JsonObject ref(String kind, String digest) {
    return JsonObject.builder().put("kind", kind).put("digest", digest).build();
  }

  private static JsonObject record(Object bytes) {
    return StrictJsonParser.parseObject((byte[]) bytes, ParseLimits.TRUSTED_RECORD);
  }

  private static String time(Object value) {
    return Timestamps.format(Sql.instant(value));
  }

  private static JsonArray strings(Object value) throws SQLException {
    List<JsonValue> out = new ArrayList<>();
    if (value instanceof Array array) {
      for (Object item : (Object[]) array.getArray()) {
        out.add(new JsonString(String.valueOf(item)));
      }
    }
    return new JsonArray(out);
  }

  private static int clamp(int limit) {
    return Math.min(Math.max(limit, 1), 100);
  }
}
