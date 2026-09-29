package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.digest.Digest;
import java.util.Optional;

/**
 * A bundle whose signatures, key scope, schema binding and validity were verified against the
 * pinned trust file. Activation rules (anti-rollback, review, delay) are applied separately.
 *
 * @param bundle verified contents
 * @param digest bundle digest
 * @param authorKey key id of the valid AUTHOR signature
 * @param reviewerKey key id of the valid REVIEWER signature, if present
 */
public record VerifiedBundle(
    PolicyBundle bundle, Digest digest, String authorKey, Optional<String> reviewerKey) {

  public boolean reviewed() {
    return reviewerKey.isPresent();
  }
}
