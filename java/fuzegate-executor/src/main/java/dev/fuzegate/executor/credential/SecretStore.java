package dev.fuzegate.executor.credential;

import java.time.Instant;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Production integration seam for a managed secret store (HashiCorp Vault, a cloud secrets manager
 * or a KMS-backed issuer; the choice is H-14). The executor authenticates to it with its own
 * workload identity, which only the executor has; the store returns a leased credential for one
 * reference. No client is bundled in this build: {@link CredentialProviders} refuses the managed
 * source until one is reviewed and added.
 */
@FunctionalInterface
public interface SecretStore {

  /**
   * Fetches the current lease for a reference.
   *
   * @throws SecretStoreException when the store cannot answer (the executor then denies)
   */
  SecretLease fetch(SecretReference reference) throws SecretStoreException;

  /**
   * A secret-store path from trusted executor configuration (never from a caller).
   *
   * @param path store path, e.g. {@code fuzegate/payments/sandbox}
   */
  record SecretReference(String path) {

    private static final Pattern FORM =
        Pattern.compile("[a-z0-9][a-z0-9._-]{0,62}(/[a-z0-9][a-z0-9._-]{0,62}){0,7}");

    public SecretReference {
      if (path == null || !FORM.matcher(path).matches()) {
        throw new IllegalArgumentException("secret reference must be a lower-case store path");
      }
    }
  }

  /** A leased secret; {@link #toString()} never shows the value. */
  final class SecretLease {

    private final String value;
    private final String version;
    private final Instant expiresAt;
    private final CredentialModel model;

    /**
     * Creates a lease.
     *
     * @param value the secret
     * @param version non-secret version id from the store
     * @param expiresAt lease expiry
     * @param model how the provider accepts it
     */
    public SecretLease(String value, String version, Instant expiresAt, CredentialModel model) {
      if (value == null || !ProviderCredential.FORM.matcher(value).matches()) {
        throw new IllegalArgumentException("leased secret has an invalid form");
      }
      this.value = value;
      this.version = Objects.requireNonNull(version, "version");
      this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt");
      this.model = Objects.requireNonNull(model, "model");
    }

    String value() {
      return value;
    }

    public String version() {
      return version;
    }

    public Instant expiresAt() {
      return expiresAt;
    }

    public CredentialModel model() {
      return model;
    }

    @Override
    public String toString() {
      return "SecretLease[" + version + ", expires " + expiresAt + ", redacted]";
    }
  }

  /** The store could not answer. The message is a fixed reason code, never secret material. */
  final class SecretStoreException extends Exception {

    private static final long serialVersionUID = 1L;

    public SecretStoreException(String reason) {
      super(reason, null, false, false);
    }
  }
}
