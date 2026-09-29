package dev.fuzegate.broker.policy;

import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A cheap per-workload token bucket applied right after authentication and before the body is read,
 * parsed or evaluated (source plan section 8: cheap checks first). Memory is bounded: at most
 * {@link #MAX_KEYS} workloads are tracked, least recently used first out.
 */
public final class AdmissionLimiter {

  static final int MAX_KEYS = 10_000;

  private final double perSecond;
  private final double burst;
  private final Clock clock;
  private final Map<String, double[]> buckets =
      new LinkedHashMap<>(256, 0.75f, true) {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, double[]> eldest) {
          return size() > MAX_KEYS;
        }
      };

  public AdmissionLimiter(int perSecond, int burst, Clock clock) {
    if (perSecond < 1 || burst < 1) {
      throw new IllegalArgumentException("admission rate and burst must be positive");
    }
    this.perSecond = perSecond;
    this.burst = burst;
    this.clock = clock;
  }

  /** Whether one more request from this workload is admitted now. */
  public synchronized boolean admit(String workloadKey) {
    double now = clock.millis() / 1000.0;
    double[] bucket = buckets.computeIfAbsent(workloadKey, k -> new double[] {burst, now});
    bucket[0] = Math.min(burst, bucket[0] + (now - bucket[1]) * perSecond);
    bucket[1] = now;
    if (bucket[0] < 1.0) {
      return false;
    }
    bucket[0] -= 1.0;
    return true;
  }
}
