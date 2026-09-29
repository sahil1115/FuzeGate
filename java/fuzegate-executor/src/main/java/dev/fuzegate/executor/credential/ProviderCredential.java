package dev.fuzegate.executor.credential;

import dev.fuzegate.contracts.model.DestinationId;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Downstream authority for one registered destination, as retrieved by the executor's credential
 * provider (INV-02). The value is readable only inside this package ({@link
 * Credentials#forTransport}); {@link #toString()}, logs and exceptions never show it, and the class
 * is deliberately not serializable and has no value-based equality.
 */
public final class ProviderCredential {

  static final Pattern FORM = Pattern.compile("[\\x21-\\x7e]{32,512}");

  private final DestinationId destination;
  private final CredentialModel model;
  private final String keyVersion;
  private final Optional<Instant> expiresAt;
  private final String value;

  ProviderCredential(
      DestinationId destination,
      CredentialModel model,
      String keyVersion,
      Optional<Instant> expiresAt,
      String value) {
    this.destination = Objects.requireNonNull(destination, "destination");
    this.model = Objects.requireNonNull(model, "model");
    this.keyVersion = Objects.requireNonNull(keyVersion, "keyVersion");
    this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt");
    if (value == null || !FORM.matcher(value).matches()) {
      // Never include the value (or any part of it) in the message.
      throw new IllegalArgumentException("credential has an invalid form");
    }
    this.value = value;
  }

  public DestinationId destination() {
    return destination;
  }

  public CredentialModel model() {
    return model;
  }

  /** A non-secret identifier of the key version (for rotation evidence), never the key. */
  public String keyVersion() {
    return keyVersion;
  }

  public Optional<Instant> expiresAt() {
    return expiresAt;
  }

  String value() {
    return value;
  }

  @Override
  public String toString() {
    return "ProviderCredential[" + destination.value() + ", " + model + ", redacted]";
  }
}
