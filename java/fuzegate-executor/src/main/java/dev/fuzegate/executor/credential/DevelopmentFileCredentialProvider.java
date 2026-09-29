package dev.fuzegate.executor.credential;

import dev.fuzegate.adapters.transport.CredentialUnavailableException;
import dev.fuzegate.contracts.model.DestinationId;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * DEVELOPMENT-ONLY credential provider (DEV/CI; {@link CredentialProviders} refuses it elsewhere):
 * one static provider API key in a file mounted only into the executor, serving the registered
 * destinations of that provider.
 *
 * <ul>
 *   <li>The file is re-read at most every {@code refresh}, so replacing it rotates the key without
 *       a restart.
 *   <li>A file that cannot be read or holds a malformed key makes the credential unavailable: the
 *       previous value is dropped, not kept as a fallback.
 *   <li>Nothing here logs, prints or throws the value; reasons are fixed codes.
 * </ul>
 *
 * The key is a static key ({@link CredentialModel#STATIC_API_KEY}) with the synthetic provider's
 * full authority for the tenant data it serves; see ADR-0013 for its blast radius and rotation.
 */
public final class DevelopmentFileCredentialProvider implements CredentialProvider {

  private static final int MAX_CHARS = 512;

  private final Path file;
  private final Set<DestinationId> destinations;
  private final Clock clock;
  private final Duration refresh;
  private Optional<Loaded> loaded = Optional.empty();
  private String lastValue = "";
  private long rotations;

  /** The key as read; the version is a local rotation counter, never derived from the key. */
  private record Loaded(String value, String version, Instant readAt) {}

  public DevelopmentFileCredentialProvider(
      Path file, Set<DestinationId> destinations, Clock clock, Duration refresh) {
    this.file = Objects.requireNonNull(file, "file");
    this.destinations = Set.copyOf(destinations);
    this.clock = Objects.requireNonNull(clock, "clock");
    if (destinations.isEmpty()
        || refresh.isNegative()
        || refresh.compareTo(Duration.ofMinutes(5)) > 0) {
      throw new IllegalArgumentException("destinations and a refresh of at most five minutes");
    }
    this.refresh = refresh;
  }

  /**
   * Reads the key once to fail at startup on a missing or malformed file (the message never
   * contains key material).
   */
  public DevelopmentFileCredentialProvider verifiedAtStartup() {
    try {
      read();
    } catch (CredentialUnavailableException e) {
      throw new IllegalArgumentException(
          "provider credential file must hold one printable ASCII key of 32-512 characters ("
              + e.reason()
              + ")");
    }
    return this;
  }

  @Override
  public synchronized ProviderCredential credential(DestinationId destination) {
    if (!destinations.contains(destination)) {
      throw new CredentialUnavailableException("NO_CREDENTIAL_FOR_DESTINATION");
    }
    Instant now = clock.instant();
    if (loaded.isEmpty() || !now.isBefore(loaded.get().readAt().plus(refresh))) {
      loaded = Optional.empty();
      Loaded fresh = read();
      if (!fresh.value().equals(lastValue)) {
        rotations++;
        lastValue = fresh.value();
      }
      loaded = Optional.of(new Loaded(fresh.value(), "dev-file-v" + rotations, fresh.readAt()));
    }
    Loaded current = loaded.get();
    return new ProviderCredential(
        destination,
        CredentialModel.STATIC_API_KEY,
        current.version(),
        Optional.empty(),
        current.value());
  }

  @Override
  public CredentialModel model() {
    return CredentialModel.STATIC_API_KEY;
  }

  private Loaded read() {
    String value;
    try (InputStream in = Files.newInputStream(file)) {
      byte[] bytes = in.readNBytes(MAX_CHARS + 2);
      value = new String(bytes, StandardCharsets.US_ASCII).strip();
    } catch (IOException | RuntimeException e) {
      throw new CredentialUnavailableException("CREDENTIAL_SOURCE_UNREADABLE");
    }
    if (!ProviderCredential.FORM.matcher(value).matches()) {
      throw new CredentialUnavailableException("CREDENTIAL_MALFORMED");
    }
    return new Loaded(value, "", clock.instant());
  }

  @Override
  public String toString() {
    return "DevelopmentFileCredentialProvider[" + destinations.size() + " destinations, redacted]";
  }
}
