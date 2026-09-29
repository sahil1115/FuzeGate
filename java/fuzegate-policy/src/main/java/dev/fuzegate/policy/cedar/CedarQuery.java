package dev.fuzegate.policy.cedar;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.schema.WireEnum;
import dev.fuzegate.policy.capability.EffectClass;
import dev.fuzegate.policy.decision.RiskLevel;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;

/**
 * One authorization question in a closed, typed shape. The broker builds it from trusted records
 * only; the evaluator strictly parses it and builds the Cedar request and entities from it, so the
 * IPC channel cannot carry arbitrary entities, attributes, actions or policy text. Cedar then
 * validates the request and entities against {@link CedarSchema} a second time.
 *
 * @param tenant tenant
 * @param environment the run's environment
 * @param operation the operation (a Cedar action)
 * @param initiator initiating principal
 * @param workload acting workload (the Cedar principal)
 * @param resource target resource
 * @param task the task the request acts under
 * @param facts deterministic task facts computed by Java
 * @param capabilities registry-derived capabilities
 * @param effectClass registry-derived effect class
 * @param dataClasses registry-derived data classes
 * @param delegated whether the request arrives through delegation (denied in the pilot)
 * @param riskLevel aggregated trusted risk level
 * @param amount trusted amount, for money-moving operations
 */
public record CedarQuery(
    String tenant,
    Environment environment,
    Operation operation,
    Initiator initiator,
    Workload workload,
    Resource resource,
    Task task,
    TaskFacts facts,
    Set<Capability> capabilities,
    EffectClass effectClass,
    Set<DataClass> dataClasses,
    boolean delegated,
    RiskLevel riskLevel,
    Optional<Money> amount) {

  /**
   * The initiating principal and the operations it may have agents perform.
   *
   * @param id principal id
   * @param active whether the principal is active
   * @param operations operations the principal may authorize
   */
  public record Initiator(String id, boolean active, Set<Operation> operations) {
    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("CedarInitiator", "Initiating principal.")
            .required("id", Types.identifier("Principal id."))
            .required("active", Types.bool("Active."))
            .required("operations", operationSet())
            .build();

    public Initiator {
      Checks.present(id, "id");
      operations = enumSet(operations);
    }

    JsonObject toJson() {
      return JsonObject.builder()
          .put("id", id)
          .put("active", active)
          .put("operations", wireSet(operations))
          .build();
    }

    static Initiator fromFields(Fields f) {
      return new Initiator(
          f.string("id"), f.bool("active"), Set.copyOf(f.enums("operations", Operation.class)));
    }
  }

  /**
   * The acting workload and the operations it is registered for.
   *
   * @param id workload id
   * @param operations registered operations
   */
  public record Workload(String id, Set<Operation> operations) {
    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("CedarWorkload", "Acting workload.")
            .required("id", Types.identifier("Workload id."))
            .required("operations", operationSet())
            .build();

    public Workload {
      Checks.present(id, "id");
      operations = enumSet(operations);
    }

    JsonObject toJson() {
      return JsonObject.builder().put("id", id).put("operations", wireSet(operations)).build();
    }

    static Workload fromFields(Fields f) {
      return new Workload(f.string("id"), Set.copyOf(f.enums("operations", Operation.class)));
    }
  }

  /**
   * Target resource, with its trusted owning customer when known.
   *
   * @param kind resource kind
   * @param id resource id
   * @param customer owning customer, when resolved from a trusted source
   */
  public record Resource(ResourceKind kind, String id, Optional<String> customer) {
    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("CedarResource", "Target resource.")
            .required("kind", Types.enumOf(ResourceKind.class, "Kind."))
            .required("id", Types.identifier("Resource id."))
            .optional("customer", Types.identifier("Owning customer."))
            .build();

    public Resource {
      Checks.present(kind, "kind");
      Checks.present(id, "id");
      Checks.present(customer, "customer");
    }

    JsonObject toJson() {
      return JsonObject.builder()
          .put("kind", kind.wire())
          .put("id", id)
          .putIfPresent("customer", customer, JsonString::new)
          .build();
    }

    static Resource fromFields(Fields f) {
      return new Resource(
          f.enumValue("kind", ResourceKind.class), f.string("id"), f.optString("customer"));
    }
  }

  /**
   * The task and its trusted current state.
   *
   * @param id task id
   * @param state current lifecycle state
   * @param environment the contract's environment
   */
  public record Task(String id, TaskLifecycleState state, Environment environment) {
    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("CedarTask", "Task and current lifecycle state.")
            .required("id", Types.identifier("Task id."))
            .required("state", Types.enumOf(TaskLifecycleState.class, "State."))
            .required("environment", Types.enumOf(Environment.class, "Environment."))
            .build();

    public Task {
      Checks.present(id, "id");
      Checks.present(state, "state");
      Checks.present(environment, "environment");
    }

    JsonObject toJson() {
      return JsonObject.builder()
          .put("id", id)
          .put("state", state.wire())
          .put("environment", environment.wire())
          .build();
    }

    static Task fromFields(Fields f) {
      return new Task(
          f.string("id"),
          f.enumValue("state", TaskLifecycleState.class),
          f.enumValue("environment", Environment.class));
    }
  }

  /**
   * Deterministic task facts established by Java before evaluation.
   *
   * @param assigned trusted assignment to this run
   * @param active ACTIVE and inside its validity window
   * @param environmentMatches contract environment equals the run environment
   * @param versionCurrent bound version, digest and generation are current
   * @param operationAllowed operation allowed and not prohibited by the contract
   * @param resourceInScope target inside the contract's resource scope
   */
  public record TaskFacts(
      boolean assigned,
      boolean active,
      boolean environmentMatches,
      boolean versionCurrent,
      boolean operationAllowed,
      boolean resourceInScope) {

    public static final TaskFacts ALL_TRUE = new TaskFacts(true, true, true, true, true, true);

    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("CedarTaskFacts", "Deterministic task facts.")
            .required("assigned", Types.bool("Assigned."))
            .required("active", Types.bool("Active."))
            .required("environment_matches", Types.bool("Environment matches."))
            .required("version_current", Types.bool("Version current."))
            .required("operation_allowed", Types.bool("Operation allowed."))
            .required("resource_in_scope", Types.bool("Resource in scope."))
            .build();

    JsonObject toJson() {
      return JsonObject.builder()
          .put("assigned", assigned)
          .put("active", active)
          .put("environment_matches", environmentMatches)
          .put("version_current", versionCurrent)
          .put("operation_allowed", operationAllowed)
          .put("resource_in_scope", resourceInScope)
          .build();
    }

    static TaskFacts fromFields(Fields f) {
      return new TaskFacts(
          f.bool("assigned"),
          f.bool("active"),
          f.bool("environment_matches"),
          f.bool("version_current"),
          f.bool("operation_allowed"),
          f.bool("resource_in_scope"));
    }
  }

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("CedarQuery", "Typed authorization question for the Cedar evaluator.")
          .required("tenant", Types.identifier("Tenant."))
          .required("environment", Types.enumOf(Environment.class, "Run environment."))
          .required(
              "operation", Types.enumSubset("Operation with a Cedar action.", CedarSchema.ACTIONS))
          .required("initiator", Initiator.SCHEMA)
          .required("workload", Workload.SCHEMA)
          .required("resource", Resource.SCHEMA)
          .required("task", Task.SCHEMA)
          .required("task_facts", TaskFacts.SCHEMA)
          .required(
              "capabilities",
              Types.set(Types.enumOf(Capability.class, "Capability."), 1, 8, "Capabilities."))
          .required("effect_class", Types.enumOf(EffectClass.class, "Effect class."))
          .required(
              "data_classes",
              Types.set(Types.enumOf(DataClass.class, "Data class."), 0, 8, "Data classes."))
          .required("delegated", Types.bool("Delegated."))
          .required("risk_level", Types.enumOf(RiskLevel.class, "Risk level."))
          .optional("amount", Money.SCHEMA)
          .build();

  public CedarQuery {
    Checks.present(tenant, "tenant");
    Checks.present(environment, "environment");
    Checks.present(operation, "operation");
    Checks.rule(CedarSchema.ACTIONS.contains(operation), "operation", "no Cedar action");
    Checks.present(initiator, "initiator");
    Checks.present(workload, "workload");
    Checks.present(resource, "resource");
    Checks.present(task, "task");
    Checks.present(facts, "task_facts");
    capabilities = enumSet(capabilities);
    Checks.rule(!capabilities.isEmpty(), "capabilities", "at least one capability");
    Checks.present(effectClass, "effect_class");
    dataClasses = enumSet(dataClasses);
    Checks.present(riskLevel, "risk_level");
    Checks.present(amount, "amount");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("tenant", tenant)
        .put("environment", environment.wire())
        .put("operation", operation.wire())
        .put("initiator", initiator.toJson())
        .put("workload", workload.toJson())
        .put("resource", resource.toJson())
        .put("task", task.toJson())
        .put("task_facts", facts.toJson())
        .put("capabilities", wireSet(capabilities))
        .put("effect_class", effectClass.wire())
        .put("data_classes", wireSet(dataClasses))
        .put("delegated", delegated)
        .put("risk_level", riskLevel.wire())
        .putIfPresent("amount", amount, Money::toJson)
        .build();
  }

  public static CedarQuery fromFields(Fields f) {
    return new CedarQuery(
        f.string("tenant"),
        f.enumValue("environment", Environment.class),
        f.enumValue("operation", Operation.class),
        f.object("initiator", Initiator::fromFields),
        f.object("workload", Workload::fromFields),
        f.object("resource", Resource::fromFields),
        f.object("task", Task::fromFields),
        f.object("task_facts", TaskFacts::fromFields),
        Set.copyOf(f.enums("capabilities", Capability.class)),
        f.enumValue("effect_class", EffectClass.class),
        Set.copyOf(f.enums("data_classes", DataClass.class)),
        f.bool("delegated"),
        f.enumValue("risk_level", RiskLevel.class),
        f.optObject("amount", Money::fromFields));
  }

  private static dev.fuzegate.contracts.schema.ArraySpec operationSet() {
    return Types.set(Types.enumOf(Operation.class, "Operation."), 0, 8, "Operations.");
  }

  private static <E extends Enum<E>> Set<E> enumSet(Set<E> values) {
    Checks.present(values, "set");
    return values.isEmpty() ? Set.of() : Set.copyOf(EnumSet.copyOf(values));
  }

  /** Wire names sorted as set decoders sort them, so the JSON form is canonical. */
  private static <E extends Enum<E> & WireEnum> JsonArray wireSet(Set<E> values) {
    return Wire.enums(Sets.ofEnums(values, "set"));
  }
}
