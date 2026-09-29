package dev.fuzegate.evidence;

import dev.fuzegate.contracts.json.JsonObject;
import java.util.Collection;
import java.util.Optional;

/**
 * Custody of the keys that encrypt exported sensitive payloads (Phase 14). One key per task
 * version's sensitive content (its objective payload and full contract bytes), so erasing that
 * content is destroying one key: every export copy encrypted under it becomes undecryptable,
 * wherever it is stored, while the integrity chain (salted digests only) still verifies.
 *
 * <p>What destroying a key does not do: it does not reach a key already released to an authorized
 * auditor (the provider counts releases, and the erasure record states the count), plaintext copies
 * in the database (removed by the reviewed erasure itself), backups of either, or the immutable
 * contract bytes. A production provider is a managed KMS/HSM with its own destruction guarantees;
 * choosing it is an open decision (H-8/H-14), so only the local test double exists.
 */
public interface PayloadKeyProvider {

  /** A key was destroyed and is never re-created under the same reference. */
  final class Destroyed extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public Destroyed(String keyRef) {
      super("payload key was destroyed: " + keyRef);
    }
  }

  /** The key for a reference, created on first use. */
  byte[] keyFor(String tenant, String keyRef);

  /** The key if it exists and was not destroyed. */
  Optional<byte[]> find(String tenant, String keyRef);

  /** Destroys a key (idempotent); returns whether it is now destroyed. */
  boolean destroy(String tenant, String keyRef);

  boolean destroyed(String tenant, String keyRef);

  /**
   * Releases existing keys to an authorized verifier as a {@code fuzegate.payload-keys.v1}
   * document. Every release is counted per key: a released key is a copy outside this provider.
   */
  JsonObject release(String tenant, Collection<String> keyRefs);

  /** How many times a key was released. */
  int releases(String tenant, String keyRef);

  /** An honest label of what this provider is. */
  String assurance();
}
