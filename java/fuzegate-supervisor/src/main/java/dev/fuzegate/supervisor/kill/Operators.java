package dev.fuzegate.supervisor.kill;

import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The operator registry as the supervisor sees it (Phase 11, ADR-0016). Permissions come from the
 * database's registry, never from the token. A kill may be authorized from the last-known entry, no
 * older than the configured bound, while the database cannot be read, because a kill only ever
 * moves toward denial. A recovery is never authorized from memory: it needs the database, which
 * checks the permission again itself.
 */
public final class Operators {

  /** What an operator asks to do. */
  public enum Permission {
    KILL,
    RECOVER
  }

  /** How an authorization was established. */
  public enum Source {
    REGISTRY,
    LAST_KNOWN_REGISTRY
  }

  /** An authorized operator. */
  public record Authorized(KillStore.Operator operator, Source source) {}

  /** The registry could not be read, and no usable last-known entry exists. */
  public static final class Unavailable extends Exception {
    private static final long serialVersionUID = 1L;

    Unavailable() {
      super("operator registry unavailable");
    }
  }

  private record Known(KillStore.Operator operator, Instant at) {}

  private final KillStore store;
  private final Clock clock;
  private final Duration maxAge;
  private final Map<String, Known> known = new ConcurrentHashMap<>();

  public Operators(KillStore store, Clock clock, Duration maxAge) {
    this.store = store;
    this.clock = clock;
    this.maxAge = maxAge;
  }

  /** The operator, if registered and permitted; empty when not authorized. */
  public Optional<Authorized> authorize(
      String issuer, String subject, String tenant, Permission permission) throws Unavailable {
    String key = issuer + "\n" + subject + "\n" + tenant;
    Optional<KillStore.Operator> operator;
    Source source = Source.REGISTRY;
    try {
      operator = store.operator(issuer, subject, tenant);
      operator.ifPresentOrElse(
          o -> known.put(key, new Known(o, clock.instant())), () -> known.remove(key));
    } catch (SQLException | RuntimeException e) {
      Known k = known.get(key);
      if (permission == Permission.RECOVER
          || k == null
          || k.at().plus(maxAge).isBefore(clock.instant())) {
        throw new Unavailable();
      }
      operator = Optional.of(k.operator());
      source = Source.LAST_KNOWN_REGISTRY;
    }
    Source established = source;
    return operator
        .filter(o -> permission == Permission.KILL ? o.mayKill() : o.mayRecover())
        .map(o -> new Authorized(o, established));
  }

  /** Reloads every active operator (called on the lease tick); keeps the old view on failure. */
  public void refresh() {
    List<KillStore.Operator> all;
    try {
      all = store.activeOperators();
    } catch (SQLException | RuntimeException e) {
      return;
    }
    Instant now = clock.instant();
    known.clear();
    for (KillStore.Operator o : all) {
      known.put(o.issuer() + "\n" + o.subject() + "\n" + o.tenant(), new Known(o, now));
    }
  }
}
