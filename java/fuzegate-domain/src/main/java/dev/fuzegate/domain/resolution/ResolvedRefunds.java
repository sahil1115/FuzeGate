package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * The internal wire form of a {@link ResolvedRefund} (Phase 10): the credential-owning executor
 * resolves a refund against the provider and the stored contract, and the broker, which cannot
 * reach the provider, receives exactly this canonical document over the authenticated internal
 * route. Strictly parsed both ways; not an exported contract.
 */
public final class ResolvedRefunds {

  public static final String SCHEMA_VERSION = "fuzegate.resolved-refund.v1";

  private static final ObjectSpec DESTINATION =
      ObjectSpec.builder("ResolvedRefundDestination", "Registered destination.")
          .required("destination_id", Types.identifier("Destination id."))
          .required("destination_class", Types.enumOf(DestinationClass.class, "Class."))
          .required("environment", Types.enumOf(Environment.class, "Environment."))
          .build();

  private static final ObjectSpec SNAPSHOT =
      ObjectSpec.builder("ResolvedRefundSnapshot", "Resolved target set and version.")
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task_id", Types.identifier("Task."))
          .required("contract_version", Types.integer(1, Integer.MAX_VALUE, "Version."))
          .required("order_id", Types.identifier("Order."))
          .required("customer_id", Types.identifier("Owning customer."))
          .required("payment_id", Types.identifier("Original payment."))
          .required("recipient", Types.identifier("Refund recipient reference."))
          .required("destination", DESTINATION)
          .required("basis", Types.reasonCode("Contract entry that admitted the order."))
          .required("order_version", Types.opaqueVersion("Order version (ETag)."))
          .build();

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ResolvedRefund", "A refund resolved by the executor.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Wire version."))
          .required("arguments", RefundCreateArguments.SCHEMA)
          .required("snapshot", SNAPSHOT)
          .required("refundable_remaining", Money.SCHEMA)
          .build();

  private ResolvedRefunds() {}

  public static JsonObject toJson(ResolvedRefund refund) {
    TargetSnapshot s = refund.snapshot();
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("arguments", refund.arguments().toJson())
        .put(
            "snapshot",
            JsonObject.builder()
                .put("tenant_id", s.tenant().value())
                .put("task_id", s.task().value())
                .put("contract_version", s.contractVersion())
                .put("order_id", s.order().value())
                .put("customer_id", s.customer().value())
                .put("payment_id", s.payment().value())
                .put("recipient", s.recipient().value())
                .put(
                    "destination",
                    JsonObject.builder()
                        .put("destination_id", s.destination().id().value())
                        .put("destination_class", s.destination().destinationClass().wire())
                        .put("environment", s.destination().environment().wire())
                        .build())
                .put("basis", s.basis().name())
                .put("order_version", s.orderVersion())
                .build())
        .put("refundable_remaining", refund.refundableRemaining().toJson())
        .build();
  }

  public static byte[] bytes(ResolvedRefund refund) {
    return CanonicalJson.bytes(toJson(refund));
  }

  /** Parses the executor's answer; anything malformed is a {@code ContractViolation}. */
  public static ResolvedRefund parse(byte[] document) {
    return Contracts.parseTrusted(document, SCHEMA, ResolvedRefunds::fromFields);
  }

  /** Decodes the object form (for documents that embed a resolution). */
  public static ResolvedRefund fromFields(Fields f) {
    TargetSnapshot snapshot = f.object("snapshot", ResolvedRefunds::snapshot);
    return new ResolvedRefund(
        f.object("arguments", RefundCreateArguments::fromFields),
        snapshot,
        f.object("refundable_remaining", Money::fromFields));
  }

  private static TargetSnapshot snapshot(Fields f) {
    RegisteredDestination destination =
        f.object(
            "destination",
            d ->
                new RegisteredDestination(
                    new DestinationId(d.string("destination_id")),
                    d.enumValue("destination_class", DestinationClass.class),
                    d.enumValue("environment", Environment.class)));
    return new TargetSnapshot(
        new TenantId(f.string("tenant_id")),
        new TaskId(f.string("task_id")),
        f.integer("contract_version"),
        new ResourceId(f.string("order_id")),
        new ResourceId(f.string("customer_id")),
        new ResourceId(f.string("payment_id")),
        new ExternalRef(f.string("recipient")),
        destination,
        RefundScope.Basis.valueOf(f.string("basis")),
        f.string("order_version"));
  }
}
