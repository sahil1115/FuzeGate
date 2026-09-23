package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.CanonicalKey;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ScopeMode;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * One entry of a task's resource scope: an exact resource, or a bounded selector.
 *
 * @param kind resource kind
 * @param mode EXACT or SELECTOR
 * @param resourceId exact resource id; present iff mode is EXACT
 * @param selector bounded selector; present iff mode is SELECTOR
 */
public record ResourceScope(
    ResourceKind kind,
    ScopeMode mode,
    Optional<ResourceId> resourceId,
    Optional<ResourceSelector> selector) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ResourceScope", "Exact resource or bounded selector.")
          .required("kind", Types.enumOf(ResourceKind.class, "Resource kind."))
          .required("mode", Types.enumOf(ScopeMode.class, "EXACT or SELECTOR."))
          .optional("resource_id", Types.identifier("Exact resource (mode EXACT)."))
          .optional("selector", ResourceSelector.SCHEMA)
          .build();

  public ResourceScope {
    Checks.present(kind, "kind");
    Checks.present(mode, "mode");
    Checks.present(resourceId, "resource_id");
    Checks.present(selector, "selector");
    Checks.rule(
        (mode == ScopeMode.EXACT) == resourceId.isPresent()
            && (mode == ScopeMode.SELECTOR) == selector.isPresent(),
        "mode",
        "EXACT needs resource_id only; SELECTOR needs selector only");
  }

  public static ResourceScope exact(ResourceKind kind, String id) {
    return new ResourceScope(
        kind, ScopeMode.EXACT, Optional.of(new ResourceId(id)), Optional.empty());
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("kind", kind.wire())
        .put("mode", mode.wire())
        .putIfPresent("resource_id", resourceId, Wire::id)
        .putIfPresent("selector", selector, ResourceSelector::toJson)
        .build();
  }

  public String sortKey() {
    return CanonicalKey.of(toJson());
  }

  public static ResourceScope fromFields(Fields f) {
    return new ResourceScope(
        f.enumValue("kind", ResourceKind.class),
        f.enumValue("mode", ScopeMode.class),
        f.optString("resource_id").map(ResourceId::new),
        f.optObject("selector", ResourceSelector::fromFields));
  }
}
