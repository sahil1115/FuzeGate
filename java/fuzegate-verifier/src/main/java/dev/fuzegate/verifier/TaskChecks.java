package dev.fuzegate.verifier;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.verifier.Finding.Code;
import dev.fuzegate.verifier.StreamVerifier.Rec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

/**
 * Task-bound checks over the verified records of one task stream (Phase 14, TINV-11/12): every
 * record names this task; every version reference matches the version and digest the stream
 * recorded; an action keeps one binding and one operation; lifecycle records continue each other
 * without leaving a terminal state; an effect (a committed intent or a fenced dispatch) happens
 * only while the task is ACTIVE at the action's own version and generation, and only for an
 * operation the version allows; and each checkpoint's task summary matches the lifecycle evidence.
 *
 * <p>These are consistency checks of recorded bindings. They do not prove semantic compliance:
 * targets, amounts, destinations and data classes are recorded only as digests, and without
 * authorized payload access the allowed operations are only what the exporter attested. The report
 * lists what could not be checked.
 */
final class TaskChecks {

  static final Set<String> LIFECYCLE =
      Set.of(
          "TASK_CREATED",
          "TASK_ACTIVATED",
          "TASK_PAUSED",
          "TASK_RESUMED",
          "TASK_COMPLETED",
          "TASK_EXPIRED",
          "TASK_REVOKED",
          "TASK_VERSION_CHANGED");

  static final Set<String> TERMINAL = Set.of("COMPLETED", "EXPIRED", "REVOKED");

  /** Records that establish or send an effect. */
  static final Set<String> EFFECTS = Set.of("INTENT_COMMITTED", "DISPATCH_FENCED");

  private static final Set<String> DISCLOSURE_FIELDS =
      Set.of(
          "schema_version",
          "task_id",
          "contract_version",
          "contract_digest",
          "environment",
          "allowed_operations",
          "prohibited_operations");

  /** The operations a version allows, and where that knowledge comes from. */
  record Scope(Set<String> allowed, Set<String> prohibited, String source) {}

  static void checkDisclosureForm(Doc d) {
    d.only(DISCLOSURE_FIELDS);
    d.constant("schema_version", Formats.DISCLOSURE);
    d.id("task_id");
    d.lng("contract_version");
    d.digest("contract_digest");
    d.str("environment");
    d.strings("allowed_operations");
    d.strings("prohibited_operations");
  }

  private final StreamVerifier.Result stream;
  private final Map<Long, Optional<JsonObject>> verifiedContracts;
  private final List<Finding> failures = new ArrayList<>();
  private final Map<Long, String> versions = new TreeMap<>();
  private final Map<Long, Scope> scopes = new TreeMap<>();
  private final Set<String> scopeSources = new LinkedHashSet<>();
  private int effects;
  private int effectsScopeChecked;

  /**
   * @param stream a verified task stream
   * @param verifiedContracts per version, the contract decrypted and matched to its recorded digest
   *     (empty when payload access was not authorized or the payload is unavailable)
   */
  TaskChecks(StreamVerifier.Result stream, Map<Long, Optional<JsonObject>> verifiedContracts) {
    this.stream = stream;
    this.verifiedContracts = verifiedContracts;
  }

  List<Finding> failures() {
    return failures;
  }

  private void fail(Code code, long seq, String detail) {
    failures.add(new Finding(code, stream.name(), seq, detail));
  }

  /** Runs every check; returns the task section of the report. */
  JsonObject run() {
    String task = stream.id;
    String state = null;
    long generation = 0;
    long version = 0;
    Map<String, List<Object>> actions = new HashMap<>();
    Map<Long, String[]> stateAtSeq = new TreeMap<>();
    for (Rec r : stream.records) {
      Doc b = r.body();
      Optional<String> taskId = b.optStr("task_id");
      if (taskId.isEmpty()) {
        fail(Code.TASK_BINDING_MISSING, r.seq(), r.type() + " in a task stream names no task");
        break;
      }
      if (!taskId.get().equals(task)) {
        fail(Code.TASK_BINDING_MISMATCH, r.seq(), r.type() + " names another task");
        break;
      }
      if (r.type().equals("TASK_VERSION_RECORDED")) {
        long v = b.lng("contract_version");
        String d = b.str("contract_digest");
        String known = versions.putIfAbsent(v, d);
        if (known != null && !known.equals(d)) {
          fail(Code.CONTRACT_BINDING_MISMATCH, r.seq(), "version " + v + " recorded twice");
          break;
        }
        if (!scopeFor(r.seq(), v, d)) {
          break;
        }
      }
      Optional<Long> v = b.optLng("contract_version");
      Optional<String> d = b.optStr("contract_digest");
      if (v.isPresent() != d.isPresent()) {
        fail(Code.TASK_BINDING_MISSING, r.seq(), r.type() + " has a partial version binding");
        break;
      }
      if (v.isPresent()) {
        String recorded = versions.get(v.get());
        if (recorded == null) {
          fail(Code.TASK_VERSION_UNRECORDED, r.seq(), "version " + v.get() + " was never recorded");
          break;
        }
        if (!recorded.equals(d.get())) {
          fail(
              Code.CONTRACT_BINDING_MISMATCH,
              r.seq(),
              r.type() + " binds version " + v.get() + " to another contract digest");
          break;
        }
      }
      Optional<String> action = b.optStr("action_id");
      if (action.isPresent()) {
        if (v.isEmpty() || b.optLng("lifecycle_generation").isEmpty()) {
          fail(Code.TASK_BINDING_MISSING, r.seq(), "action record without its task binding");
          break;
        }
        List<Object> binding =
            List.of(v.get(), d.get(), b.lng("lifecycle_generation"), b.str("operation"));
        List<Object> first = actions.putIfAbsent(action.get(), binding);
        if (first != null && !first.equals(binding)) {
          fail(
              Code.ACTION_BINDING_CHANGED, r.seq(), "action changed its task binding or operation");
          break;
        }
      }
      if (LIFECYCLE.contains(r.type())) {
        String next = b.str("lifecycle_state");
        long nextGen = b.lng("lifecycle_generation");
        Optional<String> from = b.optStr("from_state");
        Optional<Long> fromGen = b.optLng("from_generation");
        String broken = null;
        if (state == null) {
          if (!r.type().equals("TASK_CREATED") || from.isPresent()) {
            broken = "the first lifecycle record is not the creation";
          }
        } else if (TERMINAL.contains(state)) {
          broken = "lifecycle continues after terminal " + state;
        } else if (!from.equals(Optional.of(state))
            || !fromGen.equals(Optional.of(generation))
            || nextGen < generation) {
          broken = "does not continue the recorded state and generation";
        } else if (r.type().equals("TASK_RESUMED") && !state.equals("PAUSED")) {
          broken = "resumed from " + state;
        } else if (r.type().equals("TASK_VERSION_CHANGED")
            && !b.optLng("from_contract_version").equals(Optional.of(version))) {
          broken = "version change from another version";
        }
        if (broken != null) {
          fail(Code.LIFECYCLE_BROKEN, r.seq(), r.type() + ": " + broken);
          break;
        }
        state = next;
        generation = nextGen;
        version = v.orElse(version);
      }
      if (EFFECTS.contains(r.type())) {
        effects++;
        long gen = b.lng("lifecycle_generation");
        if (!"ACTIVE".equals(state) || gen != generation || v.get() != version) {
          fail(
              Code.EFFECT_OUTSIDE_ACTIVE_TASK,
              r.seq(),
              r.type() + " while the task was " + state + " at generation " + generation);
          break;
        }
        Scope scope = scopes.get(v.get());
        String op = b.str("operation");
        if (scope != null) {
          effectsScopeChecked++;
          if (!scope.allowed().contains(op) || scope.prohibited().contains(op)) {
            fail(
                Code.OPERATION_OUTSIDE_TASK_SCOPE,
                r.seq(),
                op + " is outside version " + v.get() + " (" + scope.source() + ")");
            break;
          }
        }
      }
      stateAtSeq.put(
          r.seq(),
          state == null
              ? null
              : new String[] {state, Long.toString(generation), Long.toString(version)});
    }
    if (failures.isEmpty()) {
      checkpointSummaries(stateAtSeq);
    }
    List<JsonValue> notChecked = new ArrayList<>();
    for (String s :
        List.of(
            "resource scope (customers, orders, tickets, recipients): recorded only as digests",
            "amounts, budgets and ceilings: not in the evidence envelope",
            "destinations and data classes: not in the evidence envelope",
            "objective text: descriptive only, never an authorization boundary")) {
      notChecked.add(new JsonString(s));
    }
    if (scopeSources.contains("EXPORTER_ATTESTED")) {
      notChecked.add(
          new JsonString(
              "allowed operations of EXPORTER_ATTESTED versions: signed by the exporter but not"
                  + " matched to the contract digest (no authorized payload access, or erased)"));
    }
    return JsonObject.builder()
        .put("task_id", task)
        .put("final_lifecycle_state", state == null ? "NONE" : state)
        .put("final_lifecycle_generation", generation)
        .put("final_contract_version", version)
        .put("versions_recorded", versions.size())
        .put("actions", actions.size())
        .put("effect_records", effects)
        .put("effect_records_scope_checked", effectsScopeChecked)
        .put(
            "scope_sources",
            new JsonArray(
                List.copyOf(
                    scopeSources.stream().map(s -> (JsonValue) new JsonString(s)).toList())))
        .put(
            "checked",
            new JsonArray(
                List.of(
                    new JsonString("every record names this task"),
                    new JsonString("version and contract digest bindings"),
                    new JsonString("one binding and operation per action"),
                    new JsonString("lifecycle continuity; nothing after a terminal state"),
                    new JsonString("effects only while ACTIVE at the action's version/generation"),
                    new JsonString("effect operations within the version's allowed operations"),
                    new JsonString("checkpoint task summaries against lifecycle evidence"))))
        .put("not_independently_checked", new JsonArray(notChecked))
        .build();
  }

  /** Establishes the scope of one recorded version; false when a failure was recorded. */
  private boolean scopeFor(long seq, long version, String digest) {
    Doc disclosure = stream.disclosures.get(version);
    Optional<JsonObject> contract = verifiedContracts.getOrDefault(version, Optional.empty());
    if (disclosure == null) {
      fail(Code.DISCLOSURE_MISSING, seq, "no scope disclosure for version " + version);
      return false;
    }
    if (!disclosure.str("contract_digest").equals(digest)
        || !disclosure.str("task_id").equals(stream.id)) {
      fail(Code.DISCLOSURE_MISMATCH, seq, "disclosure is for another contract");
      return false;
    }
    Set<String> allowed = Set.copyOf(disclosure.strings("allowed_operations"));
    Set<String> prohibited = Set.copyOf(disclosure.strings("prohibited_operations"));
    if (contract.isPresent()) {
      Doc c = Doc.of(contract.get(), "contract");
      Set<String> cAllowed = Set.copyOf(c.strings("allowed_operations"));
      Set<String> cProhibited =
          c.has("prohibited_operations")
              ? Set.copyOf(c.strings("prohibited_operations"))
              : Set.of();
      if (!cAllowed.equals(allowed)
          || !cProhibited.equals(prohibited)
          || !Objects.equals(c.optStr("environment"), disclosure.optStr("environment"))
          || !Objects.equals(c.optStr("task_id"), Optional.of(stream.id))
          || !Objects.equals(c.optLng("contract_version"), Optional.of(version))) {
        fail(Code.DISCLOSURE_MISMATCH, seq, "disclosure differs from the verified contract");
        return false;
      }
      scopes.put(version, new Scope(cAllowed, cProhibited, "CONTRACT_VERIFIED"));
      scopeSources.add("CONTRACT_VERIFIED");
    } else {
      scopes.put(version, new Scope(allowed, prohibited, "EXPORTER_ATTESTED"));
      scopeSources.add("EXPORTER_ATTESTED");
    }
    return true;
  }

  private void checkpointSummaries(Map<Long, String[]> stateAtSeq) {
    for (StreamVerifier.Checkpoint cp : stream.checkpoints) {
      Doc c = Doc.of(cp.body(), "checkpoint");
      String[] at = stateAtSeq.get(cp.seqTo());
      boolean claims = c.has("task_lifecycle_state");
      if (!c.optStr("task_id").equals(Optional.of(stream.id)) || (at == null) == claims) {
        fail(Code.TASK_BINDING_MISSING, cp.seq(), "checkpoint task summary missing or unexpected");
        return;
      }
      if (at != null
          && (!c.str("task_lifecycle_state").equals(at[0])
              || c.lng("task_lifecycle_generation") != Long.parseLong(at[1])
              || c.lng("task_contract_version") != Long.parseLong(at[2])
              || !c.str("task_contract_digest").equals(versions.get(Long.parseLong(at[2]))))) {
        fail(
            Code.TASK_BINDING_MISMATCH,
            cp.seq(),
            "checkpoint task summary differs from the lifecycle evidence");
        return;
      }
    }
  }
}
