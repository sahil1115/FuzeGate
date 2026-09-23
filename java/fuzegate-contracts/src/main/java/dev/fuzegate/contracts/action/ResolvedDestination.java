package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * A registered destination resolved from trusted records (never a caller-supplied URL or account).
 *
 * @param id registered destination id
 * @param destinationClass destination class
 */
public record ResolvedDestination(DestinationId id, DestinationClass destinationClass) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "ResolvedDestination", "Registered destination resolved from trusted records.")
          .required("destination_id", Types.identifier("Registered destination id."))
          .required("destination_class", Types.enumOf(DestinationClass.class, "Destination class."))
          .build();

  public ResolvedDestination {
    Checks.present(id, "destination_id");
    Checks.present(destinationClass, "destination_class");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("destination_id", id.value())
        .put("destination_class", destinationClass.wire())
        .build();
  }

  public static ResolvedDestination fromFields(Fields f) {
    return new ResolvedDestination(
        new DestinationId(f.string("destination_id")),
        f.enumValue("destination_class", DestinationClass.class));
  }
}
