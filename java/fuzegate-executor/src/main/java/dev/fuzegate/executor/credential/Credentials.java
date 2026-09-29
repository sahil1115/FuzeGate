package dev.fuzegate.executor.credential;

import dev.fuzegate.adapters.transport.CredentialUnavailableException;
import dev.fuzegate.adapters.transport.DestinationCredential;
import dev.fuzegate.contracts.model.DestinationId;

/** Hands a provider's credential to the constrained transport of one destination, per request. */
public final class Credentials {

  private Credentials() {}

  /**
   * The transport-side view of a provider for one destination. Each request asks the provider
   * again, so a rotated or revoked credential takes effect at once, and an unavailable provider
   * means the request is not sent. A static-key provider's credential is attached as the bearer
   * credential the provider expects.
   */
  public static DestinationCredential forTransport(
      CredentialProvider provider, DestinationId destination) {
    return new DestinationCredential() {
      @Override
      public String bearerToken() {
        ProviderCredential credential = provider.credential(destination);
        if (!credential.destination().equals(destination)) {
          throw new CredentialUnavailableException("CREDENTIAL_FOR_OTHER_DESTINATION");
        }
        return credential.value();
      }

      @Override
      public String toString() {
        return "DestinationCredential[" + destination.value() + ", redacted]";
      }
    };
  }
}
