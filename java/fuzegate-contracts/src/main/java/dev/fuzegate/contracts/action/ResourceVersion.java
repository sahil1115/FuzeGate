package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * The authoritative version (e.g. ETag) of a resource at binding time.
 *
 * @param resource resource
 * @param version opaque printable-ASCII version token from the protected system
 */
public record ResourceVersion(ResourceRef resource, String version) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ResourceVersion", "Authoritative resource version at binding time.")
          .required("kind", Types.enumOf(ResourceKind.class, "Resource kind."))
          .required("resource_id", Types.identifier("Resource id."))
          .required("version", Types.opaqueVersion("Opaque version/ETag."))
          .build();

  public ResourceVersion {
    Checks.present(resource, "resource");
    Checks.rule(
        version != null && Types.OPAQUE_VERSION.matcher(version).matches(), "version", "format");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("kind", resource.kind().wire())
        .put("resource_id", resource.id().value())
        .put("version", version)
        .build();
  }

  public static ResourceVersion fromFields(Fields f) {
    return new ResourceVersion(
        new ResourceRef(
            f.enumValue("kind", ResourceKind.class), new ResourceId(f.string("resource_id"))),
        f.string("version"));
  }
}
