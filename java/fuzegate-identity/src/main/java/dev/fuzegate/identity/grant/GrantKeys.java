package dev.fuzegate.identity.grant;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Grant signing and verification keys from local trusted configuration files. There is no key
 * discovery: the verification keys are pinned, and a key id a grant names that is not pinned is an
 * unknown key. A trust file that contains private key material is refused.
 */
public final class GrantKeys {

  private static final int MAX_FILE_BYTES = 16 * 1024;
  private static final int MAX_KEYS = 8;

  private static final ObjectSpec TRUSTED_KEY =
      ObjectSpec.builder("GrantTrustedKey", "One pinned grant verification key.")
          .required("key_id", Types.identifier(64, "Key id."))
          .required("public_key", Types.text(256, "base64url X.509 Ed25519 public key."))
          .build();

  private static final ObjectSpec TRUST_FILE =
      ObjectSpec.builder("GrantTrustFile", "Pinned grant verification keys.")
          .required("keys", Types.list(TRUSTED_KEY, 1, MAX_KEYS, "Keys."))
          .build();

  private static final ObjectSpec SIGNING_FILE =
      ObjectSpec.builder("GrantSigningKey", "The control service's grant signing key.")
          .required("key_id", Types.identifier(64, "Key id."))
          .required("private_key", Types.text(256, "base64url PKCS#8 Ed25519 private key."))
          .build();

  private GrantKeys() {}

  /**
   * The control service's signing key.
   *
   * @param keyId key id recorded with each grant
   * @param key private key
   */
  public record Signer(String keyId, PrivateKey key) {

    public SignedGrant sign(ApprovalGrant grant) {
      return new SignedGrant(grant, keyId, GrantSigning.sign(grant, key));
    }

    @Override
    public String toString() {
      return "Signer[" + keyId + "]";
    }
  }

  /** Pinned verification keys by key id. */
  public static final class Trust {
    private final Map<String, PublicKey> keys;

    public Trust(Map<String, PublicKey> keys) {
      if (keys.isEmpty() || keys.size() > MAX_KEYS) {
        throw new IllegalArgumentException("one to eight pinned keys");
      }
      this.keys = Map.copyOf(keys);
    }

    public Optional<PublicKey> key(String keyId) {
      return Optional.ofNullable(keys.get(keyId));
    }
  }

  public static Signer loadSigner(Path file) {
    JsonObject tree = read(file);
    return Contracts.decode(
        SIGNING_FILE,
        tree,
        f -> new Signer(f.string("key_id"), GrantSigning.decodePrivate(f.string("private_key"))));
  }

  public static Trust loadTrust(Path file) {
    JsonObject tree = read(file);
    if (tree.get("private_key").isPresent()) {
      throw new IllegalArgumentException("a trust file must not contain private key material");
    }
    return Contracts.decode(TRUST_FILE, tree, GrantKeys::trust);
  }

  private static Trust trust(Fields f) {
    Map<String, PublicKey> keys = new HashMap<>();
    List<Map.Entry<String, PublicKey>> entries =
        f.objects(
            "keys",
            k -> Map.entry(k.string("key_id"), GrantSigning.decodePublic(k.string("public_key"))));
    for (Map.Entry<String, PublicKey> entry : entries) {
      if (keys.put(entry.getKey(), entry.getValue()) != null) {
        throw new IllegalArgumentException("duplicate key id");
      }
    }
    return new Trust(keys);
  }

  /** The trust-file document for public keys (for provisioning and tests). */
  public static String trustDocument(Map<String, PublicKey> keys) {
    StringBuilder out = new StringBuilder("{\"keys\":[");
    boolean first = true;
    for (Map.Entry<String, PublicKey> entry : new TreeMap<>(keys).entrySet()) {
      out.append(first ? "" : ",")
          .append("{\"key_id\":\"")
          .append(entry.getKey())
          .append("\",\"public_key\":\"")
          .append(GrantSigning.encodePublic(entry.getValue()))
          .append("\"}");
      first = false;
    }
    return out.append("]}").toString();
  }

  /** The signing-key document (for provisioning and tests). */
  public static String signerDocument(String keyId, PrivateKey key) {
    return "{\"key_id\":\""
        + keyId
        + "\",\"private_key\":\""
        + GrantSigning.encodePrivate(key)
        + "\"}";
  }

  private static JsonObject read(Path file) {
    try {
      byte[] bytes = Files.readAllBytes(file);
      if (bytes.length > MAX_FILE_BYTES) {
        throw new IllegalArgumentException("key file too large");
      }
      return StrictJsonParser.parseObject(bytes, ParseLimits.TRUSTED_RECORD);
    } catch (IOException e) {
      throw new UncheckedIOException("key file unreadable", e);
    }
  }
}
