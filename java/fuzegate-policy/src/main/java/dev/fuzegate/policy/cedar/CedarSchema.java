package dev.fuzegate.policy.cedar;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.Operation;
import java.util.List;

/**
 * The platform-owned Cedar schema (version 1). Java builds every entity and context from trusted
 * records to exactly this shape, and every bundle binds to its digest; a bundle cannot bring its
 * own schema. Policies are validated against it in strict mode when a bundle is loaded, and each
 * request and its entities are validated against it again at evaluation time.
 */
public final class CedarSchema {

  public static final String VERSION = "fuzegate.cedar-schema.v1";

  public static final String NAMESPACE = "FuzeGate";

  /** Operations with a Cedar action. Unregistered operations have no action and cannot match. */
  public static final List<Operation> ACTIONS =
      List.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY);

  public static final String TEXT =
      """
      namespace FuzeGate {
        entity Tenant;
        entity Customer in [Tenant];
        entity Principal in [Tenant] { active: Bool, operations: Set<String> };
        entity Workload in [Tenant] { operations: Set<String> };
        entity Resource in [Customer, Tenant] { kind: String };
        entity Task in [Tenant] { state: String, environment: String };
        type TaskFacts = {
          assigned: Bool,
          active: Bool,
          environment_matches: Bool,
          version_current: Bool,
          operation_allowed: Bool,
          resource_in_scope: Bool
        };
        type ActionContext = {
          tenant: Tenant,
          environment: String,
          operation: String,
          initiator: Principal,
          task: Task,
          task_facts: TaskFacts,
          capabilities: Set<String>,
          effect_class: String,
          data_classes: Set<String>,
          delegated: Bool,
          risk_level: String,
          amount_minor?: Long,
          currency?: String
        };
        action "support.read", "refund.create", "customer.reply" appliesTo {
          principal: [Workload],
          resource: [Resource],
          context: ActionContext
        };
      }
      """;

  public static final Digest DIGEST = Digests.of(DigestDomain.CEDAR_SCHEMA, new JsonString(TEXT));

  private CedarSchema() {}
}
