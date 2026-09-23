package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.SelectorField;
import dev.fuzegate.contracts.model.SelectorMembership;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;

/**
 * A constrained, resolvable selector: equality on one field against an explicit, bounded value set,
 * with a hard membership cap. There is no wildcard and no "all resources" form, so unbounded scope
 * cannot be expressed (TINV-10).
 *
 * @param field field matched
 * @param values explicit allowed values (a set, 1..32)
 * @param membership SNAPSHOT (approved member list) or BOUNDED_DYNAMIC (re-resolved before effect)
 * @param maxMembers hard cap on resolved members (1..1000)
 */
public record ResourceSelector(
    SelectorField field, List<ResourceId> values, SelectorMembership membership, long maxMembers) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ResourceSelector", "Bounded equality selector; no wildcards exist.")
          .required("field", Types.enumOf(SelectorField.class, "Field matched."))
          .required("values", Types.set(Types.identifier("Allowed value."), 1, 32, "Values."))
          .required("membership", Types.enumOf(SelectorMembership.class, "Membership semantics."))
          .required("max_members", Types.integer(1, 1_000, "Hard cap on resolved members."))
          .build();

  public ResourceSelector {
    Checks.present(field, "field");
    values = Sets.ofIds(Checks.present(values, "values"), "values");
    Checks.rule(!values.isEmpty() && values.size() <= 32, "values", "1 to 32 values");
    Checks.present(membership, "membership");
    Checks.range(maxMembers, 1, 1_000, "max_members");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("field", field.wire())
        .put("values", Wire.ids(values))
        .put("membership", membership.wire())
        .put("max_members", maxMembers)
        .build();
  }

  public static ResourceSelector fromFields(Fields f) {
    return new ResourceSelector(
        f.enumValue("field", SelectorField.class),
        f.strings("values").stream().map(ResourceId::new).toList(),
        f.enumValue("membership", SelectorMembership.class),
        f.integer("max_members"));
  }
}
