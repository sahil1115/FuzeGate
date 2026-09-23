package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.AuthorityFields;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.SchemaValidator;
import dev.fuzegate.contracts.schema.TextRules;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.schema.WireEnum;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * UNTRUSTED caller input: what an agent proposes. Nothing here is authority. Identity, tenant, task
 * assignment, environment, capability, risk, classification, approval, recipient and destination
 * are derived by FuzeGate and are rejected if a caller supplies them ({@link
 * ViolationCode#UNTRUSTED_AUTHORITY_FIELD}).
 *
 * @param requestId caller correlation id (no authority)
 * @param idempotencyKey caller idempotency key
 * @param taskRef optional task lookup hint; never proof of assignment (TINV-05)
 * @param arguments operation-specific arguments
 * @param rationale optional agent rationale, displayed only as unverified content
 */
public record ActionProposal(
    RequestId requestId,
    IdempotencyKey idempotencyKey,
    Optional<TaskId> taskRef,
    ActionArguments arguments,
    Optional<String> rationale) {

  public static final String SCHEMA_VERSION = "fuzegate.action-proposal.v1";
  public static final int MAX_RATIONALE_CODE_POINTS = 4_000;

  private static final Set<String> ROOT_MEMBERS =
      Set.of(
          "schema_version",
          "action",
          "request_id",
          "idempotency_key",
          "task_ref",
          "arguments",
          "rationale");

  public ActionProposal {
    Checks.present(requestId, "request_id");
    Checks.present(idempotencyKey, "idempotency_key");
    Checks.present(taskRef, "task_ref");
    Checks.present(arguments, "arguments");
    Checks.present(rationale, "rationale");
    rationale.ifPresent(r -> TextRules.check(r, "/rationale"));
    rationale.ifPresent(
        r ->
            Checks.rule(
                r.codePointCount(0, r.length()) <= MAX_RATIONALE_CODE_POINTS,
                "rationale",
                "rationale too long"));
  }

  public Operation operation() {
    return arguments.operation();
  }

  private static final Map<Operation, ObjectSpec> VARIANTS = new EnumMap<>(Operation.class);

  static {
    for (Operation operation : ActionArguments.REGISTERED) {
      VARIANTS.put(operation, buildSchema(operation));
    }
  }

  /** Schema of the proposal for one registered operation (the exported schema is their oneOf). */
  public static ObjectSpec schemaFor(Operation operation) {
    ObjectSpec spec = VARIANTS.get(operation);
    if (spec == null) {
      throw new ContractViolation(
          ViolationCode.UNSUPPORTED_ACTION, "/action", "operation is not registered");
    }
    return spec;
  }

  private static ObjectSpec buildSchema(Operation operation) {
    ObjectSpec arguments = ActionArguments.schemaFor(operation);
    return ObjectSpec.builder(
            "ActionProposal_" + arguments.name().replace("Arguments", ""),
            "UNTRUSTED agent proposal for " + operation.wire() + ". Carries no authority.")
        .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
        .required("action", Types.constant(operation.wire(), "Registered operation."))
        .required("request_id", Types.identifier("Caller correlation id; no authority."))
        .required("idempotency_key", Types.identifier(128, "Caller idempotency key."))
        .optional(
            "task_ref",
            Types.identifier("Task lookup hint only; never proof of assignment (TINV-05)."))
        .required("arguments", arguments)
        .optional(
            "rationale",
            Types.text(
                MAX_RATIONALE_CODE_POINTS, "Agent rationale; shown only as UNVERIFIED content."))
        .build();
  }

  public static List<ObjectSpec> schemas() {
    return ActionArguments.REGISTERED.stream().map(ActionProposal::schemaFor).toList();
  }

  /**
   * Parses untrusted bytes. Order: strict JSON; root authority/unknown members; schema version;
   * registered action; full closed-schema validation; typed construction.
   */
  public static ActionProposal parse(byte[] document) {
    JsonObject tree = StrictJsonParser.parseObject(document, ParseLimits.UNTRUSTED_INPUT);
    for (String name : tree.members().keySet()) {
      if (!ROOT_MEMBERS.contains(name)) {
        String path = "/" + StrictJsonParser.escapePointer(name);
        if (AuthorityFields.isAuthorityAssertion(name)) {
          throw new ContractViolation(
              ViolationCode.UNTRUSTED_AUTHORITY_FIELD, path, "caller may not assert authority");
        }
        throw new ContractViolation(ViolationCode.UNKNOWN_FIELD, path, "unknown member");
      }
    }
    JsonValue version =
        tree.get("schema_version")
            .orElseThrow(
                () ->
                    new ContractViolation(
                        ViolationCode.MISSING_FIELD, "/schema_version", "required"));
    if (!(version instanceof JsonString(String v)) || !SCHEMA_VERSION.equals(v)) {
      throw new ContractViolation(
          ViolationCode.UNSUPPORTED_SCHEMA_VERSION, "/schema_version", "unsupported version");
    }
    JsonValue action =
        tree.get("action")
            .orElseThrow(
                () -> new ContractViolation(ViolationCode.MISSING_FIELD, "/action", "required"));
    if (!(action instanceof JsonString(String wire))) {
      throw new ContractViolation(ViolationCode.INVALID_TYPE, "/action", "expected string");
    }
    Operation operation = WireEnum.parse(Operation.class, wire);
    if (operation == null || !ActionArguments.REGISTERED.contains(operation)) {
      throw new ContractViolation(
          ViolationCode.UNSUPPORTED_ACTION, "/action", "operation is not registered");
    }
    SchemaValidator.validate(schemaFor(operation), tree, "");
    return fromFields(operation, new Fields(tree, ""));
  }

  private static ActionProposal fromFields(Operation operation, Fields f) {
    return new ActionProposal(
        new RequestId(f.string("request_id")),
        new IdempotencyKey(f.string("idempotency_key")),
        f.optString("task_ref").map(TaskId::new),
        f.object("arguments", a -> ActionArguments.fromFields(operation, a)),
        f.optString("rationale"));
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("action", operation().wire())
        .put("request_id", requestId.value())
        .put("idempotency_key", idempotencyKey.value())
        .putIfPresent("task_ref", taskRef, Wire::id)
        .put("arguments", arguments.toJson())
        .putIfPresent("rationale", rationale, JsonString::new)
        .build();
  }

  /**
   * Idempotency comparison digest: covers schema_version, action, task_ref and arguments. Excludes
   * request_id (correlation), idempotency_key (the lookup key itself) and rationale (unverified
   * prose that can never change what is executed). Same key + different digest = conflict.
   */
  public Digest requestDigest() {
    return Digests.of(
        DigestDomain.ACTION_REQUEST,
        JsonObject.builder()
            .put("schema_version", SCHEMA_VERSION)
            .put("action", operation().wire())
            .putIfPresent("task_ref", taskRef, Wire::id)
            .put("arguments", arguments.toJson())
            .build());
  }
}
