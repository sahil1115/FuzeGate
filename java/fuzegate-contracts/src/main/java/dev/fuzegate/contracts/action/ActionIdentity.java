package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;
import java.util.Optional;

/**
 * TRUSTED identity of an action, derived from verified infrastructure (never from caller input).
 *
 * @param tenant tenant
 * @param initiatingPrincipal human or workflow principal on whose behalf the run acts
 * @param workload verified agent workload identity
 * @param run verified run
 * @param parentAction parent action for delegated work (always empty in the pilot)
 * @param delegationChain ordered delegation chain, outermost first (always empty in the pilot)
 */
public record ActionIdentity(
    TenantId tenant,
    PrincipalId initiatingPrincipal,
    WorkloadId workload,
    RunId run,
    Optional<ActionId> parentAction,
    List<WorkloadId> delegationChain) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ActionIdentity", "Trusted identity derived from verified infrastructure.")
          .required("tenant_id", Types.identifier("Tenant."))
          .required("initiating_principal", Types.identifier("Initiating principal."))
          .required("workload_id", Types.identifier("Verified workload identity."))
          .required("run_id", Types.identifier("Verified run."))
          .optional("parent_action_id", Types.identifier("Parent action (delegation only)."))
          .required(
              "delegation_chain",
              Types.list(Types.identifier("Delegating workload."), 0, 8, "Ordered chain."))
          .build();

  public ActionIdentity {
    Checks.present(tenant, "tenant_id");
    Checks.present(initiatingPrincipal, "initiating_principal");
    Checks.present(workload, "workload_id");
    Checks.present(run, "run_id");
    Checks.present(parentAction, "parent_action_id");
    delegationChain = List.copyOf(Checks.present(delegationChain, "delegation_chain"));
    Checks.rule(delegationChain.size() <= 8, "delegation_chain", "at most 8 links");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("tenant_id", tenant.value())
        .put("initiating_principal", initiatingPrincipal.value())
        .put("workload_id", workload.value())
        .put("run_id", run.value())
        .putIfPresent("parent_action_id", parentAction, Wire::id)
        .put("delegation_chain", Wire.ids(delegationChain))
        .build();
  }

  public static ActionIdentity fromFields(Fields f) {
    return new ActionIdentity(
        new TenantId(f.string("tenant_id")),
        new PrincipalId(f.string("initiating_principal")),
        new WorkloadId(f.string("workload_id")),
        new RunId(f.string("run_id")),
        f.optString("parent_action_id").map(ActionId::new),
        f.strings("delegation_chain").stream().map(WorkloadId::new).toList());
  }
}
