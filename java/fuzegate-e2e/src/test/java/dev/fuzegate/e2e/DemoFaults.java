package dev.fuzegate.e2e;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * TEST-ONLY host side of the local demo's one-shot provider faults (LUW-D6c, slice-2 design §9). It
 * runs only inside {@link LocalDemoHost}, which refuses to start outside the demo launcher in
 * DEV/CI. The launcher publishes {@code faults/arm.json} (no-overwrite); each {@link #poll} claims
 * it by atomic rename to a host-generated name, validates it independently (closed shape,
 * invocation, nonce, mode, timestamps, outage bounds), refuses while busy by the host's OWN state
 * (an armed one-shot or an active lookup outage, never a status file), and only then arms the
 * proxy. The nonce is used in a filename only after validation. Every accepted, taken, refused and
 * expired arm leaves a create-new record in the same host-only directory, archived by {@code
 * demo-down}.
 */
final class DemoFaults {

  static final Pattern NONCE = Pattern.compile("[0-9a-f]{32}");
  static final Duration MAX_LIFETIME = Duration.ofMinutes(2);
  static final Duration SKEW = Duration.ofSeconds(5);
  static final int MIN_OUTAGE = 1;
  static final int MAX_OUTAGE = 90;
  static final int MAX_BYTES = 4_096;
  private static final Set<String> BASE =
      Set.of("invocation", "nonce", "mode", "armed_at", "expires_at");
  private static final JsonMapper JSON =
      JsonMapper.builder()
          .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
          .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
          .build();

  private final Path dir;
  private final String invocation;
  private final ProviderProxy proxy;
  private final Consumer<Instant> outage;
  private final Supplier<Instant> outageUntil;
  private final Clock clock;
  private final AtomicLong seq = new AtomicLong();
  private final Map<String, Integer> outageSeconds = new ConcurrentHashMap<>();
  private final List<Map<String, Object>> events = new CopyOnWriteArrayList<>();

  /**
   * @param outage sets the executor port's lookup outage end (applied only for drop-response)
   * @param outageUntil the current outage end, read for the busy rule
   */
  DemoFaults(
      Path dir,
      String invocation,
      ProviderProxy proxy,
      Consumer<Instant> outage,
      Supplier<Instant> outageUntil,
      Clock clock) {
    this.dir = dir;
    this.invocation = invocation;
    this.proxy = proxy;
    this.outage = outage;
    this.outageUntil = outageUntil;
    this.clock = clock;
    proxy.clock = clock;
    proxy.onConsume = this::consumed;
    proxy.onExpire = this::expired;
  }

  /** One arm, validated. */
  record Request(String nonce, ProviderProxy.Mode mode, Instant expiresAt, int outageSeconds) {}

  /** Expires the pending arm when due, then claims and handles a published arm, if any. */
  void poll() {
    ProviderProxy.Arm pending = proxy.armed();
    if (pending != null) {
      proxy.expire(pending.nonce());
    }
    Path arm = dir.resolve("arm.json");
    if (!Files.exists(arm)) {
      return;
    }
    long n = seq.incrementAndGet();
    Path claimed = dir.resolve("claimed-" + n + ".json");
    try {
      Files.move(arm, claimed, StandardCopyOption.ATOMIC_MOVE);
    } catch (NoSuchFileException e) {
      return;
    } catch (AtomicMoveNotSupportedException e) {
      refuse(n, "ATOMIC_CLAIM_UNSUPPORTED", Optional.empty());
      return;
    } catch (IOException e) {
      refuse(n, "CLAIM_FAILED", Optional.empty());
      return;
    }
    byte[] bytes;
    try {
      bytes = Files.readAllBytes(claimed);
    } catch (IOException e) {
      refuse(n, "UNREADABLE", Optional.empty());
      return;
    }
    Object result = validate(bytes, clock.instant());
    if (result instanceof String reason) {
      refuse(n, reason, Optional.empty());
      return;
    }
    Request request = (Request) result;
    Instant now = clock.instant();
    if (proxy.armed() != null || now.isBefore(outageUntil.get())) {
      refuse(n, "BUSY", Optional.of(request.nonce()));
      return;
    }
    if (request.mode() == ProviderProxy.Mode.DROP_RESPONSE) {
      outageSeconds.put(request.nonce(), request.outageSeconds());
    }
    if (!proxy.arm(new ProviderProxy.Arm(request.nonce(), request.mode(), request.expiresAt()))) {
      outageSeconds.remove(request.nonce());
      refuse(n, "BUSY", Optional.of(request.nonce()));
      return;
    }
    Map<String, Object> record = new LinkedHashMap<>();
    record.put("kind", "accepted");
    record.put("nonce", request.nonce());
    record.put("mode", wire(request.mode()));
    record.put("expires_at", request.expiresAt().toString());
    if (request.mode() == ProviderProxy.Mode.DROP_RESPONSE) {
      record.put("lookup_outage_seconds", request.outageSeconds());
    }
    record.put("claimed_as", claimed.getFileName().toString());
    record.put("at", now.toString());
    write("accepted-" + request.nonce() + ".json", record);
  }

  /**
   * The validated request, or the refusal reason. Independent of the launcher: the size, a closed
   * shape with no duplicate member, the invocation, nonce, mode, timestamps and outage bounds.
   */
  Object validate(byte[] bytes, Instant now) {
    if (bytes.length == 0 || bytes.length > MAX_BYTES) {
      return "SIZE";
    }
    Map<String, Object> root;
    try {
      root =
          JSON.readValue(
              new String(bytes, StandardCharsets.UTF_8),
              new TypeReference<LinkedHashMap<String, Object>>() {});
    } catch (RuntimeException e) {
      return "MALFORMED";
    }
    if (root == null) {
      return "MALFORMED";
    }
    ProviderProxy.Mode parsed =
        switch (root.get("mode") instanceof String m ? m : "") {
          case "drop-request" -> ProviderProxy.Mode.DROP_REQUEST;
          case "drop-response" -> ProviderProxy.Mode.DROP_RESPONSE;
          default -> null;
        };
    if (parsed == null) {
      return root.containsKey("mode") ? "MODE" : "SHAPE";
    }
    Set<String> expected = new TreeSet<>(BASE);
    if (parsed == ProviderProxy.Mode.DROP_RESPONSE) {
      expected.add("lookup_outage_seconds");
    }
    if (!new TreeSet<>(root.keySet()).equals(expected)) {
      return "SHAPE";
    }
    for (String text : BASE) {
      if (!(root.get(text) instanceof String)) {
        return "SHAPE";
      }
    }
    if (!invocation.equals(root.get("invocation"))) {
      return "INVOCATION";
    }
    String nonce = (String) root.get("nonce");
    if (!NONCE.matcher(nonce).matches()) {
      return "NONCE";
    }
    Instant armedAt;
    Instant expiresAt;
    try {
      armedAt = Instant.parse((String) root.get("armed_at"));
      expiresAt = Instant.parse((String) root.get("expires_at"));
    } catch (DateTimeParseException e) {
      return "TIMESTAMP";
    }
    if (armedAt.isAfter(now.plus(SKEW))
        || !now.isBefore(expiresAt)
        || !expiresAt.isAfter(armedAt)
        || expiresAt.isAfter(armedAt.plus(MAX_LIFETIME))) {
      return "EXPIRY";
    }
    int seconds = 0;
    if (parsed == ProviderProxy.Mode.DROP_RESPONSE) {
      if (!(root.get("lookup_outage_seconds") instanceof Integer o)
          || o < MIN_OUTAGE
          || o > MAX_OUTAGE) {
        return "OUTAGE_BOUNDS";
      }
      seconds = o;
    }
    return new Request(nonce, parsed, expiresAt, seconds);
  }

  /** Runs synchronously in the proxy BEFORE the claimed write is forwarded or dropped. */
  private void consumed(ProviderProxy.Arm arm) {
    Instant now = clock.instant();
    Map<String, Object> record = new LinkedHashMap<>();
    record.put("kind", "taken");
    record.put("nonce", arm.nonce());
    record.put("mode", wire(arm.mode()));
    record.put("at", now.toString());
    Integer seconds = outageSeconds.remove(arm.nonce());
    if (arm.mode() == ProviderProxy.Mode.DROP_RESPONSE && seconds != null) {
      Instant until = now.plusSeconds(seconds);
      outage.accept(until);
      record.put("lookup_outage_until", until.toString());
    }
    write("taken-" + arm.nonce() + ".json", record);
  }

  private void expired(ProviderProxy.Arm arm) {
    outageSeconds.remove(arm.nonce());
    Map<String, Object> record = new LinkedHashMap<>();
    record.put("kind", "expired");
    record.put("nonce", arm.nonce());
    record.put("mode", wire(arm.mode()));
    record.put("at", clock.instant().toString());
    write("expired-" + arm.nonce() + ".json", record);
  }

  private void refuse(long n, String reason, Optional<String> nonce) {
    Map<String, Object> record = new LinkedHashMap<>();
    record.put("kind", "refused");
    record.put("reason", reason);
    nonce.ifPresent(v -> record.put("nonce", v));
    record.put("claimed_as", "claimed-" + n + ".json");
    record.put("at", clock.instant().toString());
    write("refused-" + n + ".json", record);
  }

  private void write(String name, Map<String, Object> record) {
    events.add(record);
    try {
      Files.write(
          dir.resolve(name),
          JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(record),
          StandardOpenOption.CREATE_NEW,
          StandardOpenOption.WRITE);
    } catch (IOException | RuntimeException e) {
      events.add(Map.of("kind", "record_failed", "name", name));
    }
  }

  static String wire(ProviderProxy.Mode mode) {
    return mode == ProviderProxy.Mode.DROP_REQUEST ? "drop-request" : "drop-response";
  }

  /** Observed fault state for the demo status (no secrets; no request bodies or queries). */
  Map<String, Object> status() {
    Map<String, Object> out = new LinkedHashMap<>();
    ProviderProxy.Arm pending = proxy.armed();
    out.put(
        "armed",
        pending == null
            ? null
            : Map.of(
                "nonce", pending.nonce(),
                "mode", wire(pending.mode()),
                "expires_at", pending.expiresAt().toString()));
    Instant until = outageUntil.get();
    out.put("lookup_outage_until", until.equals(Instant.MIN) ? null : until.toString());
    out.put("lookup_outage_active", clock.instant().isBefore(until));
    out.put("events", new ArrayList<>(events));
    return out;
  }
}
