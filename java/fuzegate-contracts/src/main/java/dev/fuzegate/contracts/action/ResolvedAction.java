package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * TRUSTED resolved action: caller arguments plus infrastructure-derived identity, trusted task
 * binding, registry-derived capabilities, resolved immutable targets and a trusted effect bound.
 * Mutable state (resource versions, policy/risk revision, kill and task lifecycle generations) is
 * not part of the action; it is bound separately by approval and execution envelopes.
 *
 * @param actionId FuzeGate action id
 * @param requestId caller correlation id
 * @param idempotencyKey caller idempotency key
 * @param requestDigest {@link ActionProposal#requestDigest()} of the originating proposal
 * @param identity trusted identity
 * @param task trusted Task Contract binding (id, version, digest)
 * @param adapter registered adapter that would execute the action
 * @param arguments canonical arguments
 * @param targets immutable resolved targets (a set)
 * @param destination registered destination, if the action sends data or money anywhere
 * @param capabilities registry-derived semantic capabilities (a set)
 * @param dataClasses data classes touched (a set)
 * @param effect trusted effect upper bound
 * @param resolvedAt resolution time
 */
public record ResolvedAction(
    ActionId actionId,
    RequestId requestId,
    IdempotencyKey idempotencyKey,
    Digest requestDigest,
    ActionIdentity identity,
    TaskBindingRef task,
    AdapterId adapter,
    ActionArguments arguments,
    List<ResourceRef> targets,
    Optional<ResolvedDestination> destination,
    List<Capability> capabilities,
    List<DataClass> dataClasses,
    EffectEstimate effect,
    Instant resolvedAt) {

  public static final String SCHEMA_VERSION = "fuzegate.resolved-action.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ResolvedAction", "TRUSTED resolved action. Never accepted from callers.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("action_id", Types.identifier("Action id."))
          .required("request_id", Types.identifier("Caller correlation id."))
          .required("idempotency_key", Types.identifier(128, "Caller idempotency key."))
          .required("request_digest", Types.digest("Proposal request digest."))
          .required("identity", ActionIdentity.SCHEMA)
          .required("task", TaskBindingRef.SCHEMA)
          .required(
              "operation", Types.enumSubset("Registered operation.", ActionArguments.REGISTERED))
          .required("adapter_id", Types.identifier("Registered adapter."))
          .required("operation_arguments", OperationArguments.SCHEMA)
          .required("targets", Types.set(ResourceRef.SCHEMA, 1, 16, "Resolved immutable targets."))
          .optional("destination", ResolvedDestination.SCHEMA)
          .required(
              "capabilities",
              Types.set(Types.enumOf(Capability.class, "Capability."), 1, 8, "Registry-derived."))
          .required(
              "data_classes",
              Types.set(
                  Types.enumOf(DataClass.class, "Data class."), 0, 7, "Data classes touched."))
          .required("effect", EffectEstimate.SCHEMA)
          .required("resolved_at", Types.timestamp("Resolution time."))
          .build();

  public ResolvedAction {
    Checks.present(actionId, "action_id");
    Checks.present(requestId, "request_id");
    Checks.present(idempotencyKey, "idempotency_key");
    Checks.present(requestDigest, "request_digest");
    Checks.present(identity, "identity");
    Checks.present(task, "task");
    Checks.present(adapter, "adapter_id");
    Checks.present(arguments, "operation_arguments");
    targets =
        Sets.sortedUnique(Checks.present(targets, "targets"), ResourceRef::sortKey, "targets");
    Checks.rule(!targets.isEmpty() && targets.size() <= 16, "targets", "1 to 16 targets");
    Checks.present(destination, "destination");
    capabilities = Sets.ofEnums(Checks.present(capabilities, "capabilities"), "capabilities");
    Checks.rule(!capabilities.isEmpty(), "capabilities", "at least one capability");
    dataClasses = Sets.ofEnums(Checks.present(dataClasses, "data_classes"), "data_classes");
    Checks.present(effect, "effect");
    Timestamps.requireMillis(Checks.present(resolvedAt, "resolved_at"), "resolved_at");
    if (arguments instanceof RefundCreateArguments refund) {
      Checks.rule(
          capabilities.contains(Capability.SPEND_MONEY), "capabilities", "refund spends money");
      Checks.rule(
          effect.maxAmount().isPresent()
              && refund.amount().notGreaterThan(effect.maxAmount().get()),
          "effect",
          "effect bound must cover the refund amount in the same currency");
    }
  }

  public Operation operation() {
    return arguments.operation();
  }

  public JsonObject toJson() {
    return material()
        .put("schema_version", SCHEMA_VERSION)
        .put("action_id", actionId.value())
        .put("request_id", requestId.value())
        .put("idempotency_key", idempotencyKey.value())
        .put("request_digest", requestDigest.value())
        .put("resolved_at", Timestamps.format(resolvedAt))
        .build();
  }

  private JsonObject.Builder material() {
    return JsonObject.builder()
        .put("identity", identity.toJson())
        .put("task", task.toJson())
        .put("operation", operation().wire())
        .put("adapter_id", adapter.value())
        .put("operation_arguments", OperationArguments.toJson(arguments))
        .put("targets", Wire.objects(targets, ResourceRef::toJson))
        .putIfPresent("destination", destination, ResolvedDestination::toJson)
        .put("capabilities", Wire.enums(capabilities))
        .put("data_classes", Wire.enums(dataClasses))
        .put("effect", effect.toJson());
  }

  /**
   * Versioned action digest ({@code fuzegate:action:v1}): identity, task binding (id, version,
   * digest), operation, adapter, arguments, targets, destination, capabilities, data classes and
   * effect bound. Excludes surrogate/correlation fields (action_id, request_id, idempotency_key,
   * request_digest, resolved_at) and all mutable state. Any material change changes the digest.
   */
  public Digest actionDigest() {
    return Digests.of(
        DigestDomain.ACTION, material().put("digest_version", "fuzegate.action.v1").build());
  }

  public static ResolvedAction fromFields(Fields f) {
    Operation operation = f.enumValue("operation", Operation.class);
    return new ResolvedAction(
        new ActionId(f.string("action_id")),
        new RequestId(f.string("request_id")),
        new IdempotencyKey(f.string("idempotency_key")),
        new Digest(f.string("request_digest")),
        f.object("identity", ActionIdentity::fromFields),
        f.object("task", TaskBindingRef::fromFields),
        new AdapterId(f.string("adapter_id")),
        f.object("operation_arguments", a -> OperationArguments.fromFields(operation, a)),
        f.objects("targets", ResourceRef::fromFields),
        f.optObject("destination", ResolvedDestination::fromFields),
        f.enums("capabilities", Capability.class),
        f.enums("data_classes", DataClass.class),
        f.object("effect", EffectEstimate::fromFields),
        f.timestamp("resolved_at"));
  }
}
