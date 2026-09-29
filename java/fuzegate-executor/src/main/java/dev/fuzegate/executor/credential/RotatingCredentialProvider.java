package dev.fuzegate.executor.credential;

import dev.fuzegate.adapters.transport.CredentialUnavailableException;
import dev.fuzegate.contracts.model.DestinationId;
import java.util.Objects;
import java.util.Optional;

/**
 * The executor's credential provider with containment rotation (Phase 11, ADR-0016). It serves its
 * delegate's credential until a containment rotation replaces the provider key: from then on it
 * serves the replacement, which exists only in this process (the supervisor never sees it). While a
 * rotation's outcome is uncertain it serves nothing, so no request uses a key that may have been
 * revoked or may be exposed. After a restart the configured source applies again; if the provider
 * already revoked that key, requests fail closed until an operator installs the replacement
 * (recovery runbook).
 */
public final class RotatingCredentialProvider implements CredentialProvider {

  private final CredentialProvider delegate;
  private Optional<String> replacement = Optional.empty();
  private boolean suspended;
  private long rotations;

  public RotatingCredentialProvider(CredentialProvider delegate) {
    this.delegate = Objects.requireNonNull(delegate, "delegate");
  }

  @Override
  public synchronized ProviderCredential credential(DestinationId destination) {
    if (suspended) {
      throw new CredentialUnavailableException("CREDENTIAL_ROTATION_UNRESOLVED");
    }
    ProviderCredential base = delegate.credential(destination);
    if (replacement.isEmpty()) {
      return base;
    }
    return new ProviderCredential(
        base.destination(),
        base.model(),
        "contained-rotation-v" + rotations,
        Optional.empty(),
        replacement.get());
  }

  @Override
  public CredentialModel model() {
    return delegate.model();
  }

  /** The key currently served (for the rotation itself, never logged or returned). */
  synchronized Optional<String> current(DestinationId destination) {
    try {
      return Optional.of(credential(destination).value());
    } catch (RuntimeException e) {
      return Optional.empty();
    }
  }

  /** Serves nothing until the rotation's outcome is resolved. */
  public synchronized void suspend() {
    suspended = true;
  }

  /** The provider accepted the replacement: serve it from now on. */
  public synchronized void replaceWith(String key) {
    if (!ProviderCredential.FORM.matcher(key).matches()) {
      throw new IllegalArgumentException("replacement key form");
    }
    replacement = Optional.of(key);
    rotations++;
    suspended = false;
  }

  /** The provider kept the old key: serve it again. */
  public synchronized void resume() {
    suspended = false;
  }

  /** The version label of the credential served now (no key material). */
  public synchronized String version() {
    return suspended
        ? "suspended"
        : replacement.isEmpty() ? "configured" : "contained-rotation-v" + rotations;
  }

  @Override
  public String toString() {
    return "RotatingCredentialProvider[" + delegate + ", redacted]";
  }
}
