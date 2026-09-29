package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Pinned bundle verification keys, loaded from a trusted, read-only deployment file. Each key has a
 * role, an explicit tenant scope and an end of validity. Rotation is adding the new key, re-signing
 * bundles, then removing the old key from this file; a bundle signed only by a removed or expired
 * key no longer verifies. The file contains public keys only.
 *
 * @param keys pinned keys by key id
 */
public record BundleTrust(Map<String, PinnedKey> keys) {

  public static final String SCHEMA_VERSION = "fuzegate.policy-trust.v1";

  static final ParseLimits LIMITS = new ParseLimits(65_536, 6, 4_096, 64);

  /**
   * One pinned verification key.
   *
   * @param keyId key id
   * @param role signing role
   * @param publicKey Ed25519 public key
   * @param notAfter end of validity (exclusive)
   * @param tenants tenants whose bundles this key may sign
   */
  public record PinnedKey(
      String keyId, KeyRole role, PublicKey publicKey, Instant notAfter, List<TenantId> tenants) {

    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("PinnedBundleKey", "Pinned bundle verification key.")
            .required("key_id", Types.identifier("Key id."))
            .required("role", Types.enumOf(KeyRole.class, "Role."))
            .required("algorithm", Types.constant(BundleSigning.ALGORITHM, "Algorithm."))
            .required("public_key", Types.opaqueVersion("Base64url X.509 public key."))
            .required("not_after", Types.timestamp("End of validity."))
            .required("tenants", Types.set(Types.identifier("Tenant."), 1, 64, "Tenant scope."))
            .build();

    public PinnedKey {
      Checks.present(keyId, "key_id");
      Checks.present(role, "role");
      Checks.present(publicKey, "public_key");
      Timestamps.requireMillis(Checks.present(notAfter, "not_after"), "not_after");
      tenants = Sets.ofIds(Checks.present(tenants, "tenants"), "tenants");
      Checks.rule(!tenants.isEmpty(), "tenants", "at least one tenant");
    }

    public boolean usableFor(TenantId tenant, Instant now) {
      return now.isBefore(notAfter) && tenants.contains(tenant);
    }

    JsonObject toJson() {
      return JsonObject.builder()
          .put("key_id", keyId)
          .put("role", role.wire())
          .put("algorithm", BundleSigning.ALGORITHM)
          .put("public_key", BundleSigning.encodePublic(publicKey))
          .put("not_after", Timestamps.format(notAfter))
          .put("tenants", Wire.ids(tenants))
          .build();
    }

    static PinnedKey fromFields(Fields f) {
      return new PinnedKey(
          f.string("key_id"),
          f.enumValue("role", KeyRole.class),
          BundleSigning.decodePublic(f.string("public_key")),
          f.timestamp("not_after"),
          f.strings("tenants").stream().map(TenantId::new).toList());
    }
  }

  static final ObjectSpec SCHEMA =
      ObjectSpec.builder("PolicyTrust", "Pinned policy bundle verification keys.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Format version."))
          .required("keys", Types.set(PinnedKey.SCHEMA, 1, 16, "Pinned keys."))
          .build();

  public BundleTrust {
    keys = Map.copyOf(keys);
    Checks.rule(!keys.isEmpty(), "keys", "at least one pinned key");
  }

  public static BundleTrust of(List<PinnedKey> keys) {
    Map<String, PinnedKey> byId = new HashMap<>();
    for (PinnedKey key : keys) {
      Checks.rule(byId.putIfAbsent(key.keyId(), key) == null, "keys", "duplicate key id");
    }
    return new BundleTrust(byId);
  }

  public Optional<PinnedKey> key(String keyId) {
    return Optional.ofNullable(keys.get(keyId));
  }

  /** Reads and strictly validates the pinned trust file; any problem refuses startup. */
  public static BundleTrust load(Path file) {
    byte[] bytes;
    try {
      bytes = Files.readAllBytes(file);
    } catch (IOException e) {
      throw new UncheckedIOException("policy trust file could not be read", e);
    }
    return parse(bytes);
  }

  public static BundleTrust parse(byte[] bytes) {
    return Contracts.parse(
        bytes, LIMITS, SCHEMA, f -> of(f.objects("keys", PinnedKey::fromFields)));
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put(
            "keys",
            Wire.objects(
                Sets.sortedUnique(List.copyOf(keys.values()), PinnedKey::keyId, "keys"),
                PinnedKey::toJson))
        .build();
  }
}
