package dev.fuzegate.contracts.read;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;

/**
 * Internal broker-to-executor request for one support.read (Phase 3). Everything in it was derived
 * by the broker from verified identity, the trusted run registry and the assigned task contract;
 * nothing is copied from the agent except the requested resource id and fields, which the broker
 * has already checked against task scope. Sent only with a service token for the executor audience.
 * Not part of the public, exported contract set.
 *
 * @param requestId caller correlation id
 * @param requestDigest canonical digest of the agent's proposal
 * @param tenant tenant (from the run registry)
 * @param workload workload (verified identity)
 * @param run run (verified identity + registry)
 * @param principal initiating principal (from the run registry)
 * @param task bound task contract version
 * @param lifecycleGeneration task lifecycle generation at resolution time
 * @param resourceKind TICKET or ORDER
 * @param resourceId resource to read
 * @param allowedCustomers customers the contract names; the provider must confirm ownership
 * @param fields fields requested
 */
public record SupportReadEnvelope(
    RequestId requestId,
    Digest requestDigest,
    TenantId tenant,
    WorkloadId workload,
    RunId run,
    PrincipalId principal,
    TaskBindingRef task,
    long lifecycleGeneration,
    ResourceKind resourceKind,
    ResourceId resourceId,
    List<ResourceId> allowedCustomers,
    List<SupportField> fields) {

  public static final String SCHEMA_VERSION = "fuzegate.support-read-envelope.v1";
  public static final ParseLimits LIMITS = new ParseLimits(16_384, 4, 512, 32);

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("SupportReadEnvelope", "Internal broker-to-executor support.read request.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Envelope version."))
          .required("request_id", Types.identifier("Caller correlation id."))
          .required("request_digest", Types.digest("Proposal digest."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("workload_id", Types.identifier("Workload."))
          .required("run_id", Types.identifier("Run."))
          .required("initiating_principal", Types.identifier("Initiating principal."))
          .required("task", TaskBindingRef.SCHEMA)
          .required(
              "lifecycle_generation", Types.integer(1, Types.MAX_SAFE, "Lifecycle generation."))
          .required(
              "resource_kind",
              Types.enumSubset("Resource kind.", List.of(ResourceKind.TICKET, ResourceKind.ORDER)))
          .required("resource_id", Types.identifier("Resource id."))
          .required(
              "allowed_customers",
              Types.set(Types.identifier("Customer."), 1, 32, "Customers named by the task."))
          .required(
              "fields",
              Types.set(Types.enumOf(SupportField.class, "Field."), 1, 6, "Requested fields."))
          .build();

  public SupportReadEnvelope {
    Checks.present(requestId, "request_id");
    Checks.present(requestDigest, "request_digest");
    Checks.present(tenant, "tenant_id");
    Checks.present(workload, "workload_id");
    Checks.present(run, "run_id");
    Checks.present(principal, "initiating_principal");
    Checks.present(task, "task");
    Checks.range(lifecycleGeneration, 1, Types.MAX_SAFE, "lifecycle_generation");
    Checks.rule(
        resourceKind == ResourceKind.TICKET || resourceKind == ResourceKind.ORDER,
        "resource_kind",
        "TICKET or ORDER");
    Checks.present(resourceId, "resource_id");
    allowedCustomers = Sets.ofIds(Checks.present(allowedCustomers, "allowed_customers"), "c");
    Checks.rule(
        !allowedCustomers.isEmpty() && allowedCustomers.size() <= 32,
        "allowed_customers",
        "1 to 32 customers");
    fields = Sets.ofEnums(Checks.present(fields, "fields"), "fields");
    Checks.rule(!fields.isEmpty(), "fields", "at least one field");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("request_id", requestId.value())
        .put("request_digest", requestDigest.value())
        .put("tenant_id", tenant.value())
        .put("workload_id", workload.value())
        .put("run_id", run.value())
        .put("initiating_principal", principal.value())
        .put("task", task.toJson())
        .put("lifecycle_generation", lifecycleGeneration)
        .put("resource_kind", resourceKind.wire())
        .put("resource_id", resourceId.value())
        .put("allowed_customers", Wire.ids(allowedCustomers))
        .put("fields", Wire.enums(fields))
        .build();
  }

  /** Strictly parses an envelope received over the network. */
  public static SupportReadEnvelope parse(byte[] document) {
    return Contracts.parse(document, LIMITS, SCHEMA, SupportReadEnvelope::fromFields);
  }

  public static SupportReadEnvelope fromFields(Fields f) {
    return new SupportReadEnvelope(
        new RequestId(f.string("request_id")),
        new Digest(f.string("request_digest")),
        new TenantId(f.string("tenant_id")),
        new WorkloadId(f.string("workload_id")),
        new RunId(f.string("run_id")),
        new PrincipalId(f.string("initiating_principal")),
        f.object("task", TaskBindingRef::fromFields),
        f.integer("lifecycle_generation"),
        f.enumValue("resource_kind", ResourceKind.class),
        new ResourceId(f.string("resource_id")),
        f.strings("allowed_customers").stream().map(ResourceId::new).toList(),
        f.enums("fields", SupportField.class));
  }
}
