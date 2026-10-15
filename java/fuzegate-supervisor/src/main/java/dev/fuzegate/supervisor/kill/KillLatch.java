package dev.fuzegate.supervisor.kill;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The supervisor's deny latch (Phase 11, ADR-0016): every kill is latched here before the database
 * is asked, and stays latched until its kill-state change is written. While a tenant has an
 * unwritten latch (a tenant kill, or a run kill, which cannot be expressed without the database),
 * the supervisor renews no lease for that tenant, so executors deny its dispatches once the current
 * lease runs out, even if the database never records the kill. Latches are kept in a local file
 * when a directory is configured (written atomically), so a supervisor restart does not forget a
 * kill it could not write; without one they live in memory only (a stated limitation).
 *
 * <p>A failure to write the local file never undoes or refuses a latch (N-1, ADR-0024 repair
 * record): the latch stays in memory, keeps withholding the tenant's lease, and its persistence is
 * reported as {@link Persistence#FAILED}, never as durable. Crash durability exists only for what
 * the last successful write recorded. An unreadable file still refuses startup.
 */
public final class KillLatch {

  /** Whether a latch's current state is recorded in the local file. */
  public enum Persistence {
    /** The local file holds this latch's current state (as of the last successful write). */
    DURABLE,
    /** The last write that should have recorded this latch's current state failed. */
    FAILED,
    /** No latch directory is configured: memory only. */
    NOT_CONFIGURED
  }

  private static final Pattern FIELD = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");

  /** One latched kill. */
  public record Latch(
      String killId,
      String tenant,
      Optional<String> run,
      String reason,
      String actor,
      Instant latchedAt,
      boolean written) {}

  private static final Logger LOG = LoggerFactory.getLogger(KillLatch.class);

  private final Optional<Path> file;
  private final Map<String, Latch> latches = new LinkedHashMap<>();
  private final Map<String, Persistence> persistence = new HashMap<>();

  public KillLatch(Optional<Path> directory) {
    this.file = directory.map(d -> d.resolve("kill-latches.txt"));
    file.ifPresent(this::load);
  }

  /**
   * Latches a kill before anything else is attempted: in memory at once (withholding the tenant's
   * lease), then in the local file when configured. A malformed latch is refused and nothing is
   * latched; a failed file write is reported and never undoes the latch. Latching an id that is
   * already latched changes nothing.
   */
  public synchronized Persistence latch(Latch latch) {
    for (String value :
        List.of(latch.killId(), latch.tenant(), latch.reason(), latch.run().orElse("-"))) {
      if (!"-".equals(value) && !FIELD.matcher(value).matches()) {
        throw new IllegalArgumentException("latch field");
      }
    }
    Latch prior = latches.get(latch.killId());
    if (prior != null) {
      // The same kill again (D-G3-03b): a no-op. A written latch never becomes pending again, and a
      // pending one is not duplicated. The same id for another scope is refused.
      if (!prior.tenant().equals(latch.tenant()) || !prior.run().equals(latch.run())) {
        throw new IllegalArgumentException("latch scope");
      }
      return persistence(latch.killId());
    }
    latches.put(latch.killId(), latch);
    return persist(latch.killId());
  }

  /**
   * The kill-state change is written: the database is authoritative for it now. Returns the
   * persistence of the written mark; a failed file write leaves the file saying pending, which on a
   * restart only re-submits the (idempotent) kill.
   */
  public synchronized Persistence written(String killId) {
    Latch latch = latches.get(killId);
    if (latch != null && !latch.written()) {
      latches.put(
          killId,
          new Latch(
              latch.killId(),
              latch.tenant(),
              latch.run(),
              latch.reason(),
              latch.actor(),
              latch.latchedAt(),
              true));
      return persist(killId);
    }
    return persistence(killId);
  }

  /** Whether this latch's current state is recorded in the local file. */
  public synchronized Persistence persistence(String killId) {
    if (file.isEmpty()) {
      return Persistence.NOT_CONFIGURED;
    }
    return persistence.getOrDefault(killId, Persistence.FAILED);
  }

  /** Latches whose kill-state change is not written yet. */
  public synchronized List<Latch> pending() {
    return latches.values().stream().filter(l -> !l.written()).toList();
  }

  /** Tenants whose leases must not be renewed: any unwritten latch. */
  public synchronized Set<String> withheldTenants() {
    Set<String> tenants = new TreeSet<>();
    for (Latch l : latches.values()) {
      if (!l.written()) {
        tenants.add(l.tenant());
      }
    }
    return tenants;
  }

  public synchronized Optional<Latch> get(String killId) {
    return Optional.ofNullable(latches.get(killId));
  }

  public boolean durable() {
    return file.isPresent();
  }

  /** Writes every latch; on failure only {@code changed} is marked, the file is unchanged. */
  private Persistence persist(String changed) {
    if (file.isEmpty()) {
      return Persistence.NOT_CONFIGURED;
    }
    StringBuilder text = new StringBuilder();
    for (Latch l : latches.values()) {
      text.append(l.killId())
          .append(' ')
          .append(l.tenant())
          .append(' ')
          .append(l.run().orElse("-"))
          .append(' ')
          .append(l.reason())
          .append(' ')
          .append(l.latchedAt().toEpochMilli())
          .append(' ')
          .append(l.written() ? "W" : "P")
          .append('\n');
    }
    try {
      Path target = file.get();
      Files.createDirectories(target.getParent());
      Path temp = target.resolveSibling(target.getFileName() + ".tmp");
      Files.writeString(
          temp,
          text,
          StandardCharsets.US_ASCII,
          StandardOpenOption.CREATE,
          StandardOpenOption.TRUNCATE_EXISTING,
          StandardOpenOption.WRITE,
          StandardOpenOption.SYNC);
      Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (IOException | RuntimeException e) {
      // The latch stays in memory and keeps withholding; only its durability is lost.
      persistence.put(changed, Persistence.FAILED);
      LOG.warn(
          "kill latch {} is held in memory only: the latch file could not be written ({})",
          changed,
          e.getClass().getSimpleName());
      return Persistence.FAILED;
    }
    // The file now holds every latch's current state.
    for (String killId : latches.keySet()) {
      persistence.put(killId, Persistence.DURABLE);
    }
    return Persistence.DURABLE;
  }

  private void load(Path path) {
    if (!Files.exists(path)) {
      return;
    }
    try {
      List<Latch> loaded = new ArrayList<>();
      for (String line : Files.readAllLines(path, StandardCharsets.US_ASCII)) {
        String[] f = line.strip().split(" ", -1);
        if (f.length != 6) {
          continue;
        }
        loaded.add(
            new Latch(
                f[0],
                f[1],
                "-".equals(f[2]) ? Optional.empty() : Optional.of(f[2]),
                f[3],
                "restored",
                Instant.ofEpochMilli(Long.parseLong(f[4])),
                "W".equals(f[5])));
      }
      loaded.forEach(
          l -> {
            latches.put(l.killId(), l);
            persistence.put(l.killId(), Persistence.DURABLE);
          });
    } catch (IOException | RuntimeException e) {
      // An unreadable latch file must not silently lift a latch: refuse to start.
      throw new IllegalStateException("FG-CFG-SUPERVISOR-LATCH: kill latch file unreadable", e);
    }
  }
}
