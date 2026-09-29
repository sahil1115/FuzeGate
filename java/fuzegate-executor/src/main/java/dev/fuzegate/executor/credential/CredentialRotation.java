package dev.fuzegate.executor.credential;

import dev.fuzegate.adapters.payments.ContainmentAdapter;
import dev.fuzegate.adapters.transport.DestinationCredential;
import dev.fuzegate.contracts.model.DestinationId;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.function.Function;

/**
 * Containment rotation of the payments provider key (Phase 11, ADR-0016), performed inside the
 * executor, the only holder of the key. A new random key is generated here; only its SHA-256 goes
 * to the provider, over the scoped containment adapter authenticated with the current key. The
 * result is established from the provider's own answers, never assumed:
 *
 * <ul>
 *   <li>{@code ROTATED}: the provider replaced the key and accepts the new one; the old one is
 *       dead.
 *   <li>{@code NOT_ROTATED}: the provider refused, and the old key still works.
 *   <li>{@code UNKNOWN}: neither key could be confirmed; the executor serves no key at all until an
 *       operator resolves it (fail closed).
 *   <li>{@code UNAVAILABLE}: there is no current key to rotate from.
 * </ul>
 */
public final class CredentialRotation {

  /** The established result. */
  public enum Result {
    ROTATED,
    NOT_ROTATED,
    UNKNOWN,
    UNAVAILABLE
  }

  private static final SecureRandom RANDOM = new SecureRandom();

  private final RotatingCredentialProvider credentials;
  private final Function<DestinationCredential, ContainmentAdapter> adapters;

  /**
   * @param credentials the executor's credential provider
   * @param adapters builds a containment adapter to the approved destination with a fixed key
   */
  public CredentialRotation(
      RotatingCredentialProvider credentials,
      Function<DestinationCredential, ContainmentAdapter> adapters) {
    this.credentials = credentials;
    this.adapters = adapters;
  }

  /** Rotates the key serving {@code destination}. */
  public synchronized Result rotate(DestinationId destination) {
    Optional<String> current = credentials.current(destination);
    if (current.isEmpty()) {
      return Result.UNAVAILABLE;
    }
    byte[] raw = new byte[32];
    RANDOM.nextBytes(raw);
    String replacement = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    try (ContainmentAdapter withOld = adapters.apply(fixed(current.get()));
        ContainmentAdapter withNew = adapters.apply(fixed(replacement))) {
      ContainmentAdapter.Rotation asked = withOld.rotate(sha256Hex(replacement));
      if (asked == ContainmentAdapter.Rotation.REFUSED) {
        return Result.NOT_ROTATED;
      }
      // Rotated or uncertain: serve nothing until the provider confirms which key it accepts.
      credentials.suspend();
      if (withNew.credentialAccepted()) {
        credentials.replaceWith(replacement);
        return Result.ROTATED;
      }
      if (asked == ContainmentAdapter.Rotation.UNKNOWN && withOld.credentialAccepted()) {
        credentials.resume();
        return Result.NOT_ROTATED;
      }
      return Result.UNKNOWN;
    }
  }

  private static DestinationCredential fixed(String key) {
    return new DestinationCredential() {
      @Override
      public String bearerToken() {
        return key;
      }

      @Override
      public String toString() {
        return "DestinationCredential[rotation, redacted]";
      }
    };
  }

  private static String sha256Hex(String key) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }
}
