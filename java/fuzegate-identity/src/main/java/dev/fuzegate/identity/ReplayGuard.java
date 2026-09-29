package dev.fuzegate.identity;

import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Remembers token ids until they expire so each short-lived service token is accepted once. It is
 * bounded; when full it refuses new tokens rather than forgetting old ones (fail closed).
 */
public final class ReplayGuard {

  private final int capacity;
  private final Duration clockSkew;
  private final Map<String, Instant> seen = new ConcurrentHashMap<>();

  public ReplayGuard(int capacity, Duration clockSkew) {
    if (capacity < 1) {
      throw new IllegalArgumentException("capacity must be positive");
    }
    this.capacity = capacity;
    this.clockSkew = clockSkew;
  }

  /** True on the first use of {@code tokenId}; false on any reuse or when the guard is full. */
  public synchronized boolean firstUse(String tokenId, Instant expiresAt, Instant now) {
    if (seen.size() >= capacity) {
      evictExpired(now);
      if (seen.size() >= capacity) {
        return false;
      }
    }
    return seen.putIfAbsent(tokenId, expiresAt.plus(clockSkew)) == null;
  }

  private void evictExpired(Instant now) {
    Iterator<Map.Entry<String, Instant>> it = seen.entrySet().iterator();
    while (it.hasNext()) {
      if (!it.next().getValue().isAfter(now)) {
        it.remove();
      }
    }
  }
}
