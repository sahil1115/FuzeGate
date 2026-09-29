package dev.fuzegate.supervisor.kill;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The supervisor's deny latch (Phase 11, ADR-0016): every kill is latched here before the database
 * is asked, and stays latched until its kill-state change is written. While a tenant has an
 * unwritten latch (a tenant kill, or a run kill, which cannot be expressed without the database),
 * the supervisor renews no lease for that tenant, so executors deny its dispatches once the current
 * lease runs out, even if the database never records the kill. Latches are kept in a local file
 * when a directory is configured (written atomically), so a supervisor restart does not forget a
 * kill it could not write; without one they live in memory only (a stated limitation).
 */
public final class KillLatch {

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

  private final Optional<Path> file;
  private final Map<String, Latch> latches = new LinkedHashMap<>();

  public KillLatch(Optional<Path> directory) {
    this.file = directory.map(d -> d.resolve("kill-latches.txt"));
    file.ifPresent(this::load);
  }

  /** Latches a kill (durably, when configured) before anything else is attempted. */
  public synchronized void latch(Latch latch) {
    for (String value :
        List.of(latch.killId(), latch.tenant(), latch.reason(), latch.run().orElse("-"))) {
      if (!"-".equals(value) && !FIELD.matcher(value).matches()) {
        throw new IllegalArgumentException("latch field");
      }
    }
    latches.put(latch.killId(), latch);
    persist();
  }

  /** The kill-state change is written: the database is authoritative for it now. */
  public synchronized void written(String killId) {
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
      persist();
    }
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

  private void persist() {
    if (file.isEmpty()) {
      return;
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
    } catch (IOException e) {
      throw new UncheckedIOException("kill latch could not be persisted", e);
    }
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
      loaded.forEach(l -> latches.put(l.killId(), l));
    } catch (IOException | RuntimeException e) {
      // An unreadable latch file must not silently lift a latch: refuse to start.
      throw new IllegalStateException("FG-CFG-SUPERVISOR-LATCH: kill latch file unreadable", e);
    }
  }
}
