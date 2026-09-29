package dev.fuzegate.evidence;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * A customer-owned export destination (Phase 14). Objects are written once and never replaced,
 * deleted or given a shorter retention through this interface; the exporter holds only this
 * write-once capability. A production destination must enforce the same with the storage provider's
 * own object lock in compliance mode (ADR-0020: the provider is an open decision, H-8, so every
 * provider-specific adapter and retention check is BLOCKED).
 */
public interface EvidenceSink {

  /** What a write did. */
  enum Put {
    WRITTEN,
    /** The object already existed with exactly these bytes (an idempotent repeat). */
    ALREADY_PRESENT
  }

  /** An object already exists with different bytes; nothing was written. */
  final class Conflict extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public Conflict(String path) {
      super("write-once object exists with different content: " + path);
    }
  }

  /**
   * Writes an object that does not exist yet, retained at least until {@code retainUntil}.
   *
   * @throws Conflict if the object exists with other bytes
   * @throws IllegalArgumentException if the path is not a safe relative path or the retention is
   *     shorter than this destination's minimum
   */
  Put putIfAbsent(String path, byte[] bytes, Instant retainUntil);

  Optional<byte[]> read(String path);

  /** The retention recorded for an object. */
  Optional<Instant> retainUntil(String path);

  /** Every object, as relative paths. */
  List<String> list();

  /**
   * An honest label of what this destination is, for example {@code LOCAL_TEST_DOUBLE_NOT_WORM}.
   */
  String assurance();
}
