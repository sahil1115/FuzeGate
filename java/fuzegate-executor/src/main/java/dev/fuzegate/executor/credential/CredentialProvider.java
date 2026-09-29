package dev.fuzegate.executor.credential;

import dev.fuzegate.adapters.transport.CredentialUnavailableException;
import dev.fuzegate.contracts.model.DestinationId;

/**
 * The executor's only source of downstream authority (INV-02, AT-CRED-02). Only the executor
 * process constructs one: the broker and the workload have neither this code on their classpath nor
 * the files, mounts or secret-store identity behind it. A credential is retrieved for one
 * registered destination at the moment of use, never cached by callers, and never passed to or
 * accepted from a caller.
 *
 * <p>Implementations: {@link DevelopmentFileCredentialProvider} (DEV/CI only) and the production
 * seam {@link LeasedCredentialProvider} over a {@link SecretStore} (vault/KMS, H-14).
 */
public interface CredentialProvider {

  /** A provider that never has a credential (no source configured): every call is refused. */
  CredentialProvider NONE =
      new CredentialProvider() {
        @Override
        public ProviderCredential credential(DestinationId destination) {
          throw new CredentialUnavailableException("NO_CREDENTIAL_SOURCE");
        }

        @Override
        public CredentialModel model() {
          return CredentialModel.STATIC_API_KEY;
        }

        @Override
        public String toString() {
          return "CredentialProvider[none]";
        }
      };

  /**
   * The current credential for a registered destination.
   *
   * @throws CredentialUnavailableException when none can be supplied now (no fallback exists)
   */
  ProviderCredential credential(DestinationId destination);

  /** The credential model this provider supplies. */
  CredentialModel model();

  /** Whether a credential for the destination can be supplied now; never throws. */
  default boolean available(DestinationId destination) {
    try {
      credential(destination);
      return true;
    } catch (RuntimeException e) {
      return false;
    }
  }
}
