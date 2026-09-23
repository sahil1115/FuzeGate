package dev.fuzegate.contracts;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Locates the shared, language-neutral fixtures under {@code contracts/} at the repository root.
 */
public final class FixturePaths {

  private FixturePaths() {}

  /** Repository {@code contracts/} directory (tests run with the module directory as cwd). */
  public static Path contractsRoot() {
    Path candidate = Path.of("").toAbsolutePath();
    for (int i = 0; i < 4 && candidate != null; i++) {
      Path contracts = candidate.resolve("contracts");
      if (Files.isDirectory(contracts.resolve("fixtures"))) {
        return contracts;
      }
      candidate = candidate.getParent();
    }
    throw new IllegalStateException(
        "contracts/fixtures not found above " + Path.of("").toAbsolutePath());
  }

  public static Path fixtures() {
    return contractsRoot().resolve("fixtures").resolve("v1");
  }

  public static byte[] read(Path path) {
    try {
      return Files.readAllBytes(path);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
