package dev.fuzegate.evidence;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * A local directory standing in for the customer's export destination: <b>a test double, not WORM
 * storage and not evidence of any cloud provider's compliance</b>. It writes each object once
 * ({@code CREATE_NEW}), never overwrites, has no delete or retention-change operation, and refuses
 * a retention shorter than its minimum. Anyone with file-system access can still delete or alter
 * the files, which is exactly why production needs a provider object lock (H-8, BLOCKED).
 */
public final class LocalWriteOnceSink implements EvidenceSink {

  public static final String ASSURANCE = "LOCAL_TEST_DOUBLE_NOT_WORM";

  private static final Pattern PATH =
      Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127}){0,7}$");
  private static final String RETENTION_DIR = ".retention";

  private final Path root;
  private final Duration minimumRetention;
  private final java.time.Clock clock;

  public LocalWriteOnceSink(Path root, Duration minimumRetention, java.time.Clock clock) {
    this.root = root.toAbsolutePath().normalize();
    this.minimumRetention = minimumRetention;
    this.clock = clock;
    try {
      Files.createDirectories(this.root.resolve(RETENTION_DIR));
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  public Path root() {
    return root;
  }

  private Path resolve(String path) {
    if (!PATH.matcher(path).matches() || path.contains("..") || path.startsWith(RETENTION_DIR)) {
      throw new IllegalArgumentException("unsafe sink path");
    }
    Path p = root.resolve(path).normalize();
    if (!p.startsWith(root)) {
      throw new IllegalArgumentException("unsafe sink path");
    }
    return p;
  }

  @Override
  public synchronized Put putIfAbsent(String path, byte[] bytes, Instant retainUntil) {
    Path target = resolve(path);
    if (retainUntil.isBefore(clock.instant().plus(minimumRetention))) {
      throw new IllegalArgumentException("retention shorter than this destination's minimum");
    }
    try {
      Files.createDirectories(target.getParent());
      try {
        Files.write(target, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
      } catch (FileAlreadyExistsException e) {
        if (Arrays.equals(Files.readAllBytes(target), bytes)) {
          return Put.ALREADY_PRESENT;
        }
        throw new Conflict(path);
      }
      Path retention = root.resolve(RETENTION_DIR).resolve(path.replace('/', '~') + ".until");
      Files.writeString(
          retention,
          retainUntil.toString(),
          StandardCharsets.US_ASCII,
          StandardOpenOption.CREATE_NEW,
          StandardOpenOption.WRITE);
      return Put.WRITTEN;
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public Optional<byte[]> read(String path) {
    Path target = resolve(path);
    try {
      return Files.isRegularFile(target)
          ? Optional.of(Files.readAllBytes(target))
          : Optional.empty();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public Optional<Instant> retainUntil(String path) {
    resolve(path);
    Path retention = root.resolve(RETENTION_DIR).resolve(path.replace('/', '~') + ".until");
    try {
      return Files.isRegularFile(retention)
          ? Optional.of(
              Instant.parse(Files.readString(retention, StandardCharsets.US_ASCII).trim()))
          : Optional.empty();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public List<String> list() {
    try (Stream<Path> files = Files.walk(root)) {
      return files
          .filter(Files::isRegularFile)
          .map(p -> root.relativize(p).toString().replace('\\', '/'))
          .filter(p -> !p.startsWith(RETENTION_DIR + "/"))
          .sorted()
          .toList();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public String assurance() {
    return ASSURANCE;
  }
}
