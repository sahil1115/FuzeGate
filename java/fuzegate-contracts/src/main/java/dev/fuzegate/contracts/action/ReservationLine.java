package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Identifier;
import dev.fuzegate.contracts.model.Quantity;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * One reserved quantity against one budget dimension key (e.g. TASK/task-123 MONEY 1000 USD).
 *
 * @param dimension budget dimension
 * @param key dimension key (tenant id, task id, root task id, tool, destination...)
 * @param quantity reserved upper bound
 */
public record ReservationLine(ReservationDimension dimension, String key, Quantity quantity) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ReservationLine", "Reserved upper bound for one budget dimension key.")
          .required("dimension", Types.enumOf(ReservationDimension.class, "Budget dimension."))
          .required("key", Types.identifier("Dimension key."))
          .required("quantity", Quantity.SCHEMA)
          .build();

  public ReservationLine {
    Checks.present(dimension, "dimension");
    Identifier.require(key, Identifier.STANDARD, "key");
    Checks.present(quantity, "quantity");
  }

  public String sortKey() {
    return dimension.wire() + "/" + key + "/" + quantity.unit().wire();
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("dimension", dimension.wire())
        .put("key", key)
        .put("quantity", quantity.toJson())
        .build();
  }

  public static ReservationLine fromFields(Fields f) {
    return new ReservationLine(
        f.enumValue("dimension", ReservationDimension.class),
        f.string("key"),
        f.object("quantity", Quantity::fromFields));
  }
}
