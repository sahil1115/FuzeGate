package dev.fuzegate.policy.cedar;

import com.cedarpolicy.BasicAuthorizationEngine;
import com.cedarpolicy.model.AuthorizationRequest;
import com.cedarpolicy.model.AuthorizationResponse;
import com.cedarpolicy.model.AuthorizationSuccessResponse;
import com.cedarpolicy.model.Effect;
import com.cedarpolicy.model.ValidationRequest;
import com.cedarpolicy.model.ValidationResponse;
import com.cedarpolicy.model.entity.Entity;
import com.cedarpolicy.model.exception.AuthException;
import com.cedarpolicy.model.exception.InternalException;
import com.cedarpolicy.model.policy.Policy;
import com.cedarpolicy.model.policy.PolicySet;
import com.cedarpolicy.model.schema.Schema;
import com.cedarpolicy.value.CedarList;
import com.cedarpolicy.value.CedarMap;
import com.cedarpolicy.value.EntityTypeName;
import com.cedarpolicy.value.EntityUID;
import com.cedarpolicy.value.PrimBool;
import com.cedarpolicy.value.PrimLong;
import com.cedarpolicy.value.PrimString;
import com.cedarpolicy.value.Value;
import dev.fuzegate.contracts.schema.WireEnum;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.PolicyEffect;
import dev.fuzegate.policy.evaluator.EvaluationResult;
import dev.fuzegate.policy.evaluator.EvaluationResult.Failure;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * The actual Cedar engine (official cedar-java binding) behind FuzeGate's rules. It runs inside the
 * out-of-process evaluator (production) or in unit tests only (ADR-0004): a native fault or hang
 * must never be able to take down or stall the broker.
 *
 * <p>Rules:
 *
 * <ul>
 *   <li>each bundle policy must be exactly one static policy (no templates) whose effect equals its
 *       declared effect;
 *   <li>the whole set, including the platform guards, must pass strict schema validation;
 *   <li>every request and its entities are validated against the schema again at evaluation;
 *   <li>any evaluation error or diagnostic is a failure, never an allow: Cedar skips a policy that
 *       errors, so an erroring forbid would otherwise be silently ignored.
 * </ul>
 */
public final class CedarEngine {

  private static final EntityTypeName TENANT = type("Tenant");
  private static final EntityTypeName CUSTOMER = type("Customer");
  private static final EntityTypeName PRINCIPAL = type("Principal");
  private static final EntityTypeName WORKLOAD = type("Workload");
  private static final EntityTypeName RESOURCE = type("Resource");
  private static final EntityTypeName TASK = type("Task");
  private static final EntityTypeName ACTION = type("Action");

  /**
   * A validated policy set ready for evaluation.
   *
   * @param policies the company policies plus the platform guards
   */
  public record Compiled(PolicySet policies) {}

  /** The policies were refused; the code never includes policy text. */
  public static final class InvalidPoliciesException extends Exception {
    private static final long serialVersionUID = 1L;

    public InvalidPoliciesException(String code) {
      super(code);
    }
  }

  private final BasicAuthorizationEngine engine = new BasicAuthorizationEngine();
  private final Schema schema;

  public CedarEngine() {
    try {
      this.schema = Schema.parse(Schema.JsonOrCedar.Cedar, CedarSchema.TEXT);
    } catch (InternalException e) {
      throw new IllegalStateException("platform Cedar schema does not parse", e);
    }
  }

  /** Parses, checks and strictly validates the company policies together with the guards. */
  public Compiled compile(List<BundlePolicy> companyPolicies) throws InvalidPoliciesException {
    Set<Policy> policies = new HashSet<>();
    Set<String> ids = new HashSet<>();
    for (BundlePolicy declared : companyPolicies) {
      if (!ids.add(declared.id())) {
        throw new InvalidPoliciesException("DUPLICATE_POLICY_ID");
      }
      Policy parsed = parseOne(declared.text());
      if (effect(parsed) != declared.effect()) {
        throw new InvalidPoliciesException("DECLARED_EFFECT_MISMATCH");
      }
      policies.add(new Policy(parsed.getSource(), declared.id()));
    }
    for (GuardPolicies.Guard guard : GuardPolicies.ALL) {
      if (!ids.add(guard.id())) {
        throw new InvalidPoliciesException("DUPLICATE_POLICY_ID");
      }
      policies.add(new Policy(parseOne(guard.text()).getSource(), guard.id()));
    }
    PolicySet set = new PolicySet(policies);
    ValidationResponse validation;
    try {
      validation = engine.validate(new ValidationRequest(schema, set));
    } catch (AuthException e) {
      throw new InvalidPoliciesException("VALIDATION_FAILED");
    }
    if (!validation.validationPassed()) {
      throw new InvalidPoliciesException("SCHEMA_VALIDATION_FAILED");
    }
    return new Compiled(set);
  }

  private static Policy parseOne(String text) throws InvalidPoliciesException {
    PolicySet parsed;
    try {
      parsed = PolicySet.parsePolicies(text);
    } catch (InternalException | RuntimeException e) {
      throw new InvalidPoliciesException("POLICY_SYNTAX");
    }
    if (parsed.getNumTemplates() != 0) {
      throw new InvalidPoliciesException("TEMPLATES_NOT_ALLOWED");
    }
    if (parsed.getNumPolicies() != 1) {
      throw new InvalidPoliciesException("EXACTLY_ONE_POLICY_PER_ENTRY");
    }
    return parsed.policies.iterator().next();
  }

  private static PolicyEffect effect(Policy policy) throws InvalidPoliciesException {
    try {
      return policy.effect() == Effect.FORBID ? PolicyEffect.FORBID : PolicyEffect.PERMIT;
    } catch (InternalException | RuntimeException e) {
      throw new InvalidPoliciesException("POLICY_SYNTAX");
    }
  }

  /** Evaluates one query. Never throws for a Cedar problem: failures deny. */
  public EvaluationResult evaluate(Compiled compiled, CedarQuery query) {
    Set<Entity> entities = entities(query);
    AuthorizationRequest request =
        new AuthorizationRequest(
            new EntityUID(WORKLOAD, query.workload().id()),
            new EntityUID(ACTION, query.operation().wire()),
            new EntityUID(RESOURCE, query.resource().id()),
            Optional.of(context(query)),
            Optional.of(schema),
            true);
    AuthorizationResponse response;
    try {
      response = engine.isAuthorized(request, compiled.policies(), entities);
    } catch (AuthException | RuntimeException e) {
      return new EvaluationResult.Failed(Failure.EVALUATION_ERROR);
    }
    if (response.type != AuthorizationResponse.SuccessOrFailure.Success
        || response.success.isEmpty()) {
      return new EvaluationResult.Failed(Failure.INVALID_REQUEST);
    }
    AuthorizationSuccessResponse success = response.success.get();
    if (!success.getErrors().isEmpty()) {
      return new EvaluationResult.Failed(Failure.EVALUATION_ERROR);
    }
    Set<String> reasons =
        success.getReason().stream()
            .sorted()
            .limit(EvaluationResult.MAX_POLICY_IDS)
            .collect(Collectors.toCollection(TreeSet::new));
    return success.isAllowed()
        ? new EvaluationResult.Allowed(reasons)
        : new EvaluationResult.Denied(reasons);
  }

  private static Set<Entity> entities(CedarQuery q) {
    EntityUID tenant = new EntityUID(TENANT, q.tenant());
    Set<Entity> entities = new LinkedHashSet<>();
    entities.add(new Entity(tenant));
    Set<EntityUID> resourceParents = new HashSet<>(Set.of(tenant));
    q.resource()
        .customer()
        .ifPresent(
            c -> {
              EntityUID customer = new EntityUID(CUSTOMER, c);
              entities.add(new Entity(customer, new HashSet<>(Set.of(tenant))));
              resourceParents.add(customer);
            });
    entities.add(
        new Entity(
            new EntityUID(PRINCIPAL, q.initiator().id()),
            Map.of(
                "active",
                new PrimBool(q.initiator().active()),
                "operations",
                strings(q.initiator().operations())),
            new HashSet<>(Set.of(tenant))));
    entities.add(
        new Entity(
            new EntityUID(WORKLOAD, q.workload().id()),
            Map.of("operations", strings(q.workload().operations())),
            new HashSet<>(Set.of(tenant))));
    entities.add(
        new Entity(
            new EntityUID(RESOURCE, q.resource().id()),
            Map.of("kind", new PrimString(q.resource().kind().wire())),
            resourceParents));
    entities.add(
        new Entity(
            new EntityUID(TASK, q.task().id()),
            Map.of(
                "state", new PrimString(q.task().state().wire()),
                "environment", new PrimString(q.task().environment().wire())),
            new HashSet<>(Set.of(tenant))));
    return entities;
  }

  private static Map<String, Value> context(CedarQuery q) {
    Map<String, Value> facts = new HashMap<>();
    facts.put("assigned", new PrimBool(q.facts().assigned()));
    facts.put("active", new PrimBool(q.facts().active()));
    facts.put("environment_matches", new PrimBool(q.facts().environmentMatches()));
    facts.put("version_current", new PrimBool(q.facts().versionCurrent()));
    facts.put("operation_allowed", new PrimBool(q.facts().operationAllowed()));
    facts.put("resource_in_scope", new PrimBool(q.facts().resourceInScope()));
    Map<String, Value> context = new HashMap<>();
    context.put("tenant", new EntityUID(TENANT, q.tenant()));
    context.put("environment", new PrimString(q.environment().wire()));
    context.put("operation", new PrimString(q.operation().wire()));
    context.put("initiator", new EntityUID(PRINCIPAL, q.initiator().id()));
    context.put("task", new EntityUID(TASK, q.task().id()));
    context.put("task_facts", new CedarMap(facts));
    context.put("capabilities", strings(q.capabilities()));
    context.put("effect_class", new PrimString(q.effectClass().wire()));
    context.put("data_classes", strings(q.dataClasses()));
    context.put("delegated", new PrimBool(q.delegated()));
    context.put("risk_level", new PrimString(q.riskLevel().wire()));
    q.amount()
        .ifPresent(
            amount -> {
              context.put("amount_minor", new PrimLong(amount.minorUnits()));
              context.put("currency", new PrimString(amount.currency()));
            });
    return context;
  }

  private static <E extends Enum<E> & WireEnum> CedarList strings(Set<E> values) {
    return new CedarList(
        values.stream().map(WireEnum::wire).sorted().map(s -> (Value) new PrimString(s)).toList());
  }

  private static EntityTypeName type(String name) {
    return EntityTypeName.parse(CedarSchema.NAMESPACE + "::" + name)
        .orElseThrow(() -> new IllegalStateException("bad entity type " + name));
  }
}
