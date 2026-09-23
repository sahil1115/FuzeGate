package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;

/**
 * Destination and data-class rules of a task. Absent destinations are denied; these rules can only
 * narrow company data-release policy, never widen it.
 *
 * @param allowedDestinationClasses destination classes the task may reach (a set)
 * @param dataClassRules per data class, the destination classes it may be released to (a set)
 */
public record DestinationRules(
    List<DestinationClass> allowedDestinationClasses, List<DataClassRule> dataClassRules) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "DestinationRules", "Allowed destinations and per-data-class release rules.")
          .required(
              "allowed_destination_classes",
              Types.set(Types.enumOf(DestinationClass.class, "Class."), 0, 4, "Allowed classes."))
          .required("data_class_rules", Types.set(DataClassRule.SCHEMA, 0, 8, "Per-class rules."))
          .build();

  public DestinationRules {
    allowedDestinationClasses =
        Sets.ofEnums(
            Checks.present(allowedDestinationClasses, "allowed_destination_classes"),
            "allowed_destination_classes");
    dataClassRules =
        Sets.sortedUnique(
            Checks.present(dataClassRules, "data_class_rules"),
            r -> r.dataClass().wire(),
            "data_class_rules");
    for (DataClassRule rule : dataClassRules) {
      Checks.rule(
          allowedDestinationClasses.containsAll(rule.allowedDestinationClasses()),
          "data_class_rules",
          "a data-class rule cannot reach destinations the task does not allow");
    }
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("allowed_destination_classes", Wire.enums(allowedDestinationClasses))
        .put("data_class_rules", Wire.objects(dataClassRules, DataClassRule::toJson))
        .build();
  }

  public static DestinationRules fromFields(Fields f) {
    return new DestinationRules(
        f.enums("allowed_destination_classes", DestinationClass.class),
        f.objects("data_class_rules", DataClassRule::fromFields));
  }

  /**
   * Destination classes one data class may be released to.
   *
   * @param dataClass data class
   * @param allowedDestinationClasses allowed destination classes (a set)
   */
  public record DataClassRule(
      DataClass dataClass, List<DestinationClass> allowedDestinationClasses) {

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("DataClassRule", "Destinations one data class may be released to.")
            .required("data_class", Types.enumOf(DataClass.class, "Data class."))
            .required(
                "allowed_destination_classes",
                Types.set(Types.enumOf(DestinationClass.class, "Class."), 0, 4, "Allowed."))
            .build();

    public DataClassRule {
      Checks.present(dataClass, "data_class");
      allowedDestinationClasses =
          Sets.ofEnums(
              Checks.present(allowedDestinationClasses, "allowed_destination_classes"),
              "allowed_destination_classes");
    }

    public JsonObject toJson() {
      return JsonObject.builder()
          .put("data_class", dataClass.wire())
          .put("allowed_destination_classes", Wire.enums(allowedDestinationClasses))
          .build();
    }

    public static DataClassRule fromFields(Fields f) {
      return new DataClassRule(
          f.enumValue("data_class", DataClass.class),
          f.enums("allowed_destination_classes", DestinationClass.class));
    }
  }
}
