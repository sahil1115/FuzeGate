package dev.fuzegate.verifier;

import dev.fuzegate.contracts.json.ParseLimits;
import java.security.PublicKey;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The customer's pinned trust root ({@code fuzegate.evidence-trust.v1}): public keys only, each
 * with a role, a validity window and the one tenant it may speak for. It is loaded only together
 * with the SHA-256 of its exact bytes, which the customer pins out of band; a file that does not
 * match the pin is refused before anything is verified. Key rotation is expressed only here (a new
 * key with its window); nothing in an export can add, replace or extend a key.
 *
 * @param tenant the one tenant this trust root verifies
 * @param keys pinned keys by key id
 * @param sha256 hex SHA-256 of the file's exact bytes
 */
public record TrustRoot(String tenant, Map<String, PinnedKey> keys, String sha256) {

  /** Which statements a key may sign. */
  public enum Role {
    /** Checkpoints (batch roots) produced by the evidence exporter. */
    CHECKPOINT_SIGNER,
    /** Cosignatures and witness state produced by an independent witness. */
    WITNESS
  }

  /**
   * One pinned key.
   *
   * @param keyId key id
   * @param role what it may sign
   * @param witnessId the witness it identifies (WITNESS keys only)
   * @param publicKey Ed25519 public key
   * @param notBefore start of validity (inclusive)
   * @param notAfter end of validity (exclusive)
   */
  public record PinnedKey(
      String keyId,
      Role role,
      Optional<String> witnessId,
      PublicKey publicKey,
      Instant notBefore,
      Instant notAfter) {

    public boolean validAt(Instant t) {
      return !t.isBefore(notBefore) && t.isBefore(notAfter);
    }
  }

  /** The trust root file could not be used; nothing is verified. */
  public static final class Refused extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public Refused(String message) {
      super(message);
    }
  }

  private static final ParseLimits LIMITS = new ParseLimits(65_536, 4, 4_096, 64);

  public TrustRoot {
    keys = Map.copyOf(keys);
  }

  /**
   * Loads a trust root, refusing it unless its bytes have exactly the pinned SHA-256.
   *
   * @param bytes the file's bytes
   * @param pinnedSha256 the customer's pin: 64 lowercase hex characters
   */
  public static TrustRoot load(byte[] bytes, String pinnedSha256) {
    if (pinnedSha256 == null || !pinnedSha256.matches("^[0-9a-f]{64}$")) {
      throw new Refused(
          "TRUST_ROOT_PIN_MISSING: a trust root is used only with its pinned SHA-256");
    }
    String actual = Crypto.sha256Hex(bytes);
    if (!actual.equals(pinnedSha256.toLowerCase(Locale.ROOT))) {
      throw new Refused("TRUST_ROOT_NOT_PINNED: the trust root does not match its pinned SHA-256");
    }
    try {
      Doc doc =
          Doc.parse(bytes, LIMITS, "trust_root")
              .only(Set.of("schema_version", "tenant_id", "keys"));
      doc.constant("schema_version", Formats.TRUST_ROOT);
      String tenant = doc.id("tenant_id");
      Map<String, PinnedKey> keys = new HashMap<>();
      for (Doc k : doc.objects("keys")) {
        k.only(
            Set.of(
                "key_id",
                "role",
                "witness_id",
                "algorithm",
                "public_key",
                "not_before",
                "not_after"));
        k.constant("algorithm", Crypto.SIGNATURE_ALGORITHM);
        Role role = Role.valueOf(k.str("role"));
        Optional<String> witness =
            k.has("witness_id") ? Optional.of(k.id("witness_id")) : Optional.empty();
        if ((role == Role.WITNESS) != witness.isPresent()) {
          throw new Doc.Malformed(
              "trust_root: witness_id is required for, and only for, WITNESS keys");
        }
        PinnedKey key =
            new PinnedKey(
                k.id("key_id"),
                role,
                witness,
                Crypto.publicKey(k.str("public_key")),
                Instant.parse(k.str("not_before")),
                Instant.parse(k.str("not_after")));
        if (!key.notBefore().isBefore(key.notAfter())) {
          throw new Doc.Malformed("trust_root: empty validity window for " + key.keyId());
        }
        if (keys.putIfAbsent(key.keyId(), key) != null) {
          throw new Doc.Malformed("trust_root: duplicate key id " + key.keyId());
        }
      }
      if (keys.isEmpty()) {
        throw new Doc.Malformed("trust_root: no keys");
      }
      return new TrustRoot(tenant, keys, actual);
    } catch (Doc.Malformed | IllegalArgumentException | DateTimeParseException e) {
      throw new Refused("TRUST_ROOT_MALFORMED: " + e.getMessage());
    }
  }

  /** A key usable for the given role, if pinned. */
  public Optional<PinnedKey> key(String keyId, Role role) {
    PinnedKey key = keys.get(keyId);
    return key != null && key.role() == role ? Optional.of(key) : Optional.empty();
  }
}
