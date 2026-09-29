package dev.fuzegate.evidence;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.Formats;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * DEV/CI-only payload key custody in a local directory. <b>Not a production key provider</b>:
 * deleting a file does not guarantee the bytes are gone from the storage medium, snapshots or
 * backups. Destruction overwrites and deletes the key file and leaves a tombstone so the reference
 * is never reused. Releases are counted in a per-key file.
 */
public final class LocalPayloadKeyProvider implements PayloadKeyProvider {

  public static final String ASSURANCE = "LOCAL_FILE_KEYS_DEV_ONLY_NOT_MEDIA_ERASURE";

  private static final Pattern ID =
      Pattern.compile("^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$");

  private final Path root;
  private final SecureRandom random = new SecureRandom();

  public LocalPayloadKeyProvider(Path root) {
    this.root = root.toAbsolutePath().normalize();
  }

  private Path dir(String tenant, String keyRef) {
    if (!ID.matcher(tenant).matches() || !ID.matcher(keyRef).matches()) {
      throw new IllegalArgumentException("identifiers only");
    }
    return root.resolve(tenant);
  }

  @Override
  public synchronized byte[] keyFor(String tenant, String keyRef) {
    Path d = dir(tenant, keyRef);
    if (destroyed(tenant, keyRef)) {
      throw new Destroyed(keyRef);
    }
    Optional<byte[]> existing = find(tenant, keyRef);
    if (existing.isPresent()) {
      return existing.get();
    }
    byte[] key = new byte[Crypto.KEY_BYTES];
    random.nextBytes(key);
    try {
      Files.createDirectories(d);
      Files.writeString(
          d.resolve(keyRef + ".key"),
          Crypto.b64(key),
          StandardCharsets.US_ASCII,
          StandardOpenOption.CREATE_NEW,
          StandardOpenOption.WRITE);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return key;
  }

  @Override
  public synchronized Optional<byte[]> find(String tenant, String keyRef) {
    Path file = dir(tenant, keyRef).resolve(keyRef + ".key");
    try {
      return Files.isRegularFile(file) && !destroyed(tenant, keyRef)
          ? Optional.of(Crypto.b64(Files.readString(file, StandardCharsets.US_ASCII).trim()))
          : Optional.empty();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public synchronized boolean destroy(String tenant, String keyRef) {
    Path d = dir(tenant, keyRef);
    Path file = d.resolve(keyRef + ".key");
    try {
      Files.createDirectories(d);
      if (Files.isRegularFile(file)) {
        long size = Files.size(file);
        Files.write(file, new byte[(int) size], StandardOpenOption.TRUNCATE_EXISTING);
        Files.delete(file);
      }
      Path tombstone = d.resolve(keyRef + ".destroyed");
      if (!Files.exists(tombstone)) {
        Files.writeString(tombstone, "destroyed", StandardCharsets.US_ASCII);
      }
      return true;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public boolean destroyed(String tenant, String keyRef) {
    return Files.exists(dir(tenant, keyRef).resolve(keyRef + ".destroyed"));
  }

  @Override
  public synchronized JsonObject release(String tenant, Collection<String> keyRefs) {
    List<JsonValue> keys = new ArrayList<>();
    for (String ref : keyRefs.stream().sorted().distinct().toList()) {
      Optional<byte[]> key = find(tenant, ref);
      if (key.isEmpty()) {
        continue;
      }
      Path count = dir(tenant, ref).resolve(ref + ".releases");
      try {
        Files.writeString(
            count, Integer.toString(releases(tenant, ref) + 1), StandardCharsets.US_ASCII);
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
      keys.add(JsonObject.builder().put("key_ref", ref).put("key", Crypto.b64(key.get())).build());
    }
    return JsonObject.builder()
        .put("schema_version", Formats.PAYLOAD_KEYS)
        .put("tenant_id", tenant)
        .put("keys", new JsonArray(keys))
        .build();
  }

  @Override
  public int releases(String tenant, String keyRef) {
    Path count = dir(tenant, keyRef).resolve(keyRef + ".releases");
    try {
      return Files.isRegularFile(count)
          ? Integer.parseInt(Files.readString(count, StandardCharsets.US_ASCII).trim())
          : 0;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public String assurance() {
    return ASSURANCE;
  }
}
