package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * An immutable reference to a protected-system resource.
 *
 * @param kind resource kind
 * @param id exact resource identifier
 */
public record ResourceRef(ResourceKind kind, ResourceId id) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ResourceRef", "Immutable resource reference (kind + exact id).")
          .required("kind", Types.enumOf(ResourceKind.class, "Resource kind."))
          .required("resource_id", Types.identifier("Exact resource identifier."))
          .build();

  public ResourceRef {
    Checks.present(kind, "kind");
    Checks.present(id, "resource_id");
  }

  /** Sort key used for set semantics. */
  public String sortKey() {
    return kind.wire() + "/" + id.value();
  }

  public JsonObject toJson() {
    return JsonObject.builder().put("kind", kind.wire()).put("resource_id", id.value()).build();
  }

  public static ResourceRef fromFields(Fields f) {
    return new ResourceRef(
        f.enumValue("kind", ResourceKind.class), new ResourceId(f.string("resource_id")));
  }
}
