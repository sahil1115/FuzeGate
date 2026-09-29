package dev.fuzegate.executor.credential;

import dev.fuzegate.adapters.transport.CredentialUnavailableException;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.executor.credential.SecretStore.SecretLease;
import dev.fuzegate.executor.credential.SecretStore.SecretReference;
import dev.fuzegate.executor.credential.SecretStore.SecretStoreException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * The production credential provider over a {@link SecretStore} (FS-05). Each registered
 * destination maps to one store reference from trusted configuration.
 *
 * <ul>
 *   <li>A lease is renewed once it is within {@code renewBefore} of its expiry.
 *   <li>If renewal fails, the current lease is still used until its own expiry and never after:
 *       there is no stale fallback and no static fallback.
 *   <li>A lease that is already expired when fetched, or a store failure with no valid lease, makes
 *       the credential unavailable, and the executor then denies.
 * </ul>
 */
public final class LeasedCredentialProvider implements CredentialProvider {

  private final Map<DestinationId, SecretReference> references;
  private final SecretStore store;
  private final Clock clock;
  private final Duration renewBefore;
  private final CredentialModel model;
  private final Map<DestinationId, SecretLease> leases = new HashMap<>();

  public LeasedCredentialProvider(
      Map<DestinationId, SecretReference> references,
      SecretStore store,
      Clock clock,
      Duration renewBefore,
      CredentialModel model) {
    if (references.isEmpty()) {
      throw new IllegalArgumentException("at least one destination reference");
    }
    this.references = Map.copyOf(references);
    this.store = Objects.requireNonNull(store, "store");
    this.clock = Objects.requireNonNull(clock, "clock");
    if (renewBefore.isNegative()) {
      throw new IllegalArgumentException("renewBefore");
    }
    this.renewBefore = renewBefore;
    this.model = Objects.requireNonNull(model, "model");
  }

  @Override
  public synchronized ProviderCredential credential(DestinationId destination) {
    SecretReference reference = references.get(destination);
    if (reference == null) {
      throw new CredentialUnavailableException("NO_CREDENTIAL_FOR_DESTINATION");
    }
    Instant now = clock.instant();
    SecretLease current = leases.get(destination);
    if (current == null || !now.isBefore(current.expiresAt().minus(renewBefore))) {
      Optional<SecretLease> renewed = fetch(reference, now);
      if (renewed.isPresent()) {
        current = renewed.get();
        leases.put(destination, current);
      }
    }
    if (current == null || !now.isBefore(current.expiresAt())) {
      leases.remove(destination);
      throw new CredentialUnavailableException("CREDENTIAL_STORE_UNAVAILABLE");
    }
    if (current.model() != model) {
      throw new CredentialUnavailableException("CREDENTIAL_MODEL_MISMATCH");
    }
    return new ProviderCredential(
        destination, model, current.version(), Optional.of(current.expiresAt()), current.value());
  }

  private Optional<SecretLease> fetch(SecretReference reference, Instant now) {
    try {
      SecretLease lease = store.fetch(reference);
      return lease != null && now.isBefore(lease.expiresAt())
          ? Optional.of(lease)
          : Optional.empty();
    } catch (SecretStoreException | RuntimeException e) {
      return Optional.empty();
    }
  }

  @Override
  public CredentialModel model() {
    return model;
  }

  @Override
  public String toString() {
    return "LeasedCredentialProvider[" + references.size() + " destinations, redacted]";
  }
}
