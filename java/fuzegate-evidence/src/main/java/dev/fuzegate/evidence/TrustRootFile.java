package dev.fuzegate.evidence;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.Formats;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Writes a customer trust root ({@code fuzegate.evidence-trust.v1}) from public keys. The customer
 * keeps the file and pins its SHA-256; FuzeGate never ships one inside an export.
 */
public final class TrustRootFile {

  /**
   * One key entry.
   *
   * @param signer the key (only its public half is written)
   * @param role CHECKPOINT_SIGNER or WITNESS
   * @param witnessId the witness identity (WITNESS keys only)
   * @param notBefore start of validity
   * @param notAfter end of validity
   */
  public record Entry(
      CheckpointSigner signer,
      String role,
      Optional<String> witnessId,
      Instant notBefore,
      Instant notAfter) {}

  private TrustRootFile() {}

  public static byte[] bytes(String tenant, List<Entry> entries) {
    List<JsonValue> keys = new ArrayList<>();
    for (Entry e : entries) {
      JsonObject.Builder b =
          JsonObject.builder()
              .put("key_id", e.signer().keyId())
              .put("role", e.role())
              .put("algorithm", Crypto.SIGNATURE_ALGORITHM)
              .put("public_key", e.signer().publicKeyEncoded())
              .put("not_before", e.notBefore().toString())
              .put("not_after", e.notAfter().toString());
      e.witnessId().ifPresent(w -> b.put("witness_id", w));
      keys.add(b.build());
    }
    return CanonicalJson.bytes(
        JsonObject.builder()
            .put("schema_version", Formats.TRUST_ROOT)
            .put("tenant_id", tenant)
            .put("keys", new JsonArray(keys))
            .build());
  }
}
