package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.SchemaValidator;
import dev.fuzegate.contracts.schema.Types;
import java.util.Arrays;
import java.util.List;

/**
 * A policy bundle with its detached signatures, as stored in the bundle directory.
 *
 * @param bundle signed contents
 * @param signatures one AUTHOR signature, optionally one REVIEWER signature (1..2, distinct keys)
 */
public record SignedPolicyBundle(PolicyBundle bundle, List<Signature> signatures) {

  public static final String SCHEMA_VERSION = "fuzegate.signed-policy-bundle.v1";

  /** Hard limits for a bundle file: 1 MiB, shallow, bounded strings and collections. */
  public static final ParseLimits LIMITS = new ParseLimits(1_048_576, 8, 16_384, 128);

  /**
   * One detached signature.
   *
   * @param keyId pinned key id
   * @param value base64url Ed25519 signature
   */
  public record Signature(String keyId, String value) {
    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("BundleSignature", "Detached Ed25519 signature.")
            .required("key_id", Types.identifier("Pinned key id."))
            .required("signature", Types.opaqueVersion("Base64url Ed25519 signature."))
            .build();

    public Signature {
      Checks.present(keyId, "key_id");
      Checks.present(value, "signature");
    }

    JsonObject toJson() {
      return JsonObject.builder().put("key_id", keyId).put("signature", value).build();
    }

    static Signature fromFields(Fields f) {
      return new Signature(f.string("key_id"), f.string("signature"));
    }
  }

  static final ObjectSpec SCHEMA =
      ObjectSpec.builder("SignedPolicyBundle", "Policy bundle with detached signatures.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Envelope version."))
          .required("bundle", PolicyBundle.SCHEMA)
          .required("signatures", Types.set(Signature.SCHEMA, 1, 2, "Signatures."))
          .build();

  public SignedPolicyBundle {
    Checks.present(bundle, "bundle");
    signatures =
        Sets.sortedUnique(Checks.present(signatures, "signatures"), Signature::keyId, "signatures");
    Checks.rule(!signatures.isEmpty() && signatures.size() <= 2, "signatures", "1 or 2 signatures");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("bundle", bundle.toJson())
        .put("signatures", Wire.objects(signatures, Signature::toJson))
        .build();
  }

  public byte[] toBytes() {
    return CanonicalJson.bytes(toJson());
  }

  /**
   * Strictly parses a bundle file. The signed member must already be in the exact form FuzeGate
   * re-encodes (so what was signed is exactly what is evaluated); anything else is refused.
   */
  public static SignedPolicyBundle parse(byte[] bytes) {
    JsonObject tree = StrictJsonParser.parseObject(bytes, LIMITS);
    SchemaValidator.validate(SCHEMA, tree, "");
    Fields fields = new Fields(tree, "");
    SignedPolicyBundle signed =
        new SignedPolicyBundle(
            fields.object("bundle", PolicyBundle::fromFields),
            fields.objects("signatures", Signature::fromFields));
    byte[] received = CanonicalJson.bytes(tree.get("bundle").orElseThrow());
    byte[] decoded = CanonicalJson.bytes(signed.bundle().toJson());
    if (!Arrays.equals(received, decoded)) {
      throw new BundleRejectedException(
          BundleRejection.NON_CANONICAL, "bundle contents are not in canonical set order");
    }
    return signed;
  }
}
