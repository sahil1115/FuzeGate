package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * The policy bundle and obligation revision a decision or binding was evaluated under.
 *
 * @param bundleDigest digest of the signed policy bundle (Phase 4)
 * @param revision monotonically increasing policy/obligation revision
 */
public record PolicyRef(Digest bundleDigest, long revision) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("PolicyRef", "Policy bundle digest and obligation revision.")
          .required("bundle_digest", Types.digest("Signed policy bundle digest."))
          .required("revision", Types.nonNegative("Policy/obligation revision."))
          .build();

  public PolicyRef {
    Checks.present(bundleDigest, "bundle_digest");
    Checks.range(revision, 0, Types.MAX_SAFE, "revision");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("bundle_digest", bundleDigest.value())
        .put("revision", revision)
        .build();
  }

  public static PolicyRef fromFields(Fields f) {
    return new PolicyRef(new Digest(f.string("bundle_digest")), f.integer("revision"));
  }
}
