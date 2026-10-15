package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Lifecycle walkthrough slice 2 (LUW-D6a/c, slice-2 design §9): the TEST-ONLY one-shot provider
 * fault and its host-side arming, against a loopback stand-in for the provider. No database.
 */
@Tag("LUW-D6")
class DemoFaultsIT {

  private static final String INVOCATION = "d20261005t120000-abcdef";
  private static final String NONCE_A = "0123456789abcdef0123456789abcdef";
  private static final String NONCE_B = "fedcba9876543210fedcba9876543210";

  private final List<String> upstream = new CopyOnWriteArrayList<>();
  private final AtomicReference<Runnable> onUpstream = new AtomicReference<>(() -> {});
  private HttpServer server;
  private ProviderProxy proxy;
  private final ExecutorService pool = Executors.newCachedThreadPool();

  /** A clock tests move. */
  static final class MovableClock extends Clock {
    final AtomicReference<Instant> now =
        new AtomicReference<>(Instant.parse("2026-10-05T12:00:00Z"));

    void advance(Duration by) {
      now.updateAndGet(i -> i.plus(by));
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now.get();
    }
  }

  private void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 50);
    server.setExecutor(pool);
    server.createContext(
        "/",
        exchange -> {
          onUpstream.get().run();
          upstream.add(exchange.getRequestMethod());
          byte[] body = "ok".getBytes(StandardCharsets.US_ASCII);
          exchange.sendResponseHeaders(200, body.length);
          exchange.getResponseBody().write(body);
          exchange.close();
        });
    server.start();
    proxy = new ProviderProxy("http://127.0.0.1:" + server.getAddress().getPort());
  }

  @AfterEach
  void close() throws IOException {
    if (proxy != null) {
      proxy.close();
    }
    if (server != null) {
      server.stop(0);
    }
    pool.shutdownNow();
  }

  /** One raw request through the proxy; the full answer ("" when the proxy dropped it). */
  private String send(String method) throws IOException {
    int port = URI.create(proxy.baseUrl()).getPort();
    try (Socket s = new Socket(InetAddress.getLoopbackAddress(), port)) {
      s.getOutputStream()
          .write(
              (method
                      + " /provider/v1/tenants/t/orders/o/refunds?amount_minor=1 HTTP/1.1\r\n"
                      + "Host: 127.0.0.1\r\nContent-Length: 0\r\n\r\n")
                  .getBytes(StandardCharsets.US_ASCII));
      s.getOutputStream().flush();
      return new String(s.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);
    }
  }

  private static ProviderProxy.Arm arm(String nonce, ProviderProxy.Mode mode, Instant expires) {
    return new ProviderProxy.Arm(nonce, mode, expires);
  }

  @Test
  @Tag("LUW-D6a")
  void oneShotAppliesToExactlyTheNextWriteThenThePersistentMode() throws Exception {
    start();
    assertThat(proxy.arm(arm(NONCE_A, ProviderProxy.Mode.DROP_REQUEST, Instant.MAX))).isTrue();
    assertThat(send("POST")).as("the armed write is dropped").isEmpty();
    assertThat(upstream).isEmpty();
    assertThat(proxy.armed()).isNull();
    assertThat(send("POST")).as("the next write uses the persistent mode (PASS)").contains("200");
    assertThat(upstream).containsExactly("POST");
    assertThat(proxy.seen().stream().filter(l -> l.startsWith("ONE_SHOT"))).hasSize(1);
  }

  @Test
  @Tag("LUW-D6a")
  void readsNeverConsumeAndAreNeverFaulted() throws Exception {
    start();
    assertThat(proxy.arm(arm(NONCE_A, ProviderProxy.Mode.DROP_REQUEST, Instant.MAX))).isTrue();
    assertThat(send("GET")).contains("200");
    assertThat(send("GET")).contains("200");
    assertThat(upstream).containsExactly("GET", "GET");
    assertThat(proxy.armed()).as("reads leave the arm pending").isNotNull();
    assertThat(send("POST")).isEmpty();
    assertThat(upstream).containsExactly("GET", "GET");
  }

  @Test
  @Tag("LUW-D6a")
  void concurrentWritesConsumeTheArmExactlyOnce() throws Exception {
    start();
    List<ProviderProxy.Arm> consumed = new CopyOnWriteArrayList<>();
    proxy.onConsume = consumed::add;
    assertThat(proxy.arm(arm(NONCE_A, ProviderProxy.Mode.DROP_REQUEST, Instant.MAX))).isTrue();
    int writers = 16;
    CountDownLatch go = new CountDownLatch(1);
    List<Future<String>> answers = new ArrayList<>();
    for (int i = 0; i < writers; i++) {
      answers.add(
          pool.submit(
              () -> {
                go.await();
                return send("POST");
              }));
    }
    go.countDown();
    int dropped = 0;
    for (Future<String> f : answers) {
      dropped += f.get().isEmpty() ? 1 : 0;
    }
    assertThat(dropped).isEqualTo(1);
    assertThat(consumed).hasSize(1);
    assertThat(upstream).hasSize(writers - 1);
    assertThat(proxy.armed()).isNull();
  }

  @Test
  @Tag("LUW-D6a")
  void anExpiredArmIsNotAppliedAndCleanupClearsOnlyItsOwnArm() throws Exception {
    start();
    MovableClock clock = new MovableClock();
    proxy.clock = clock;
    List<ProviderProxy.Arm> expired = new CopyOnWriteArrayList<>();
    proxy.onExpire = expired::add;
    Instant t0 = clock.instant();
    ProviderProxy.Arm a = arm(NONCE_A, ProviderProxy.Mode.DROP_REQUEST, t0.plusSeconds(10));
    assertThat(proxy.arm(a)).isTrue();
    clock.advance(Duration.ofSeconds(11));
    assertThat(send("POST")).as("expiry is checked when the write claims it").contains("200");
    assertThat(upstream).containsExactly("POST");
    assertThat(expired).containsExactly(a);
    assertThat(proxy.armed()).isNull();

    // A newer arm of the same mode: cleanup of the old nonce must not clear it.
    ProviderProxy.Arm b =
        arm(NONCE_B, ProviderProxy.Mode.DROP_REQUEST, clock.instant().plusSeconds(10));
    assertThat(proxy.arm(b)).isTrue();
    assertThat(proxy.expire(NONCE_A)).isFalse();
    assertThat(proxy.expire(NONCE_B)).as("not yet expired").isFalse();
    assertThat(proxy.armed()).isSameAs(b);
    clock.advance(Duration.ofSeconds(10));
    assertThat(proxy.expire(NONCE_B)).isTrue();
    assertThat(proxy.armed()).isNull();
    assertThat(expired).containsExactly(a, b);
  }

  private DemoFaults host(Path dir, MovableClock clock, AtomicReference<Instant> outage) {
    return new DemoFaults(dir, INVOCATION, proxy, outage::set, outage::get, clock);
  }

  private static String arm(
      String invocation, String nonce, String mode, Instant at, Instant expires, String extra) {
    return "{\"invocation\":\""
        + invocation
        + "\",\"nonce\":\""
        + nonce
        + "\",\"mode\":\""
        + mode
        + "\",\"armed_at\":\""
        + at
        + "\",\"expires_at\":\""
        + expires
        + "\""
        + extra
        + "}";
  }

  private static List<String> names(Path dir) throws IOException {
    try (Stream<Path> files = Files.list(dir)) {
      return files.map(p -> p.getFileName().toString()).sorted().toList();
    }
  }

  @Test
  @Tag("LUW-D6c")
  void theHostRefusesMalformedForeignOrOutOfBoundsArmsWithoutUsingTheirNonce(@TempDir Path dir)
      throws Exception {
    start();
    MovableClock clock = new MovableClock();
    AtomicReference<Instant> outage = new AtomicReference<>(Instant.MIN);
    DemoFaults faults = host(dir, clock, outage);
    Instant now = clock.instant();
    Instant later = now.plusSeconds(60);
    List<String> refused =
        List.of(
            arm("d20261005t120000-zzzzzz", NONCE_A, "drop-request", now, later, ""),
            arm(INVOCATION, "../../evil", "drop-request", now, later, ""),
            arm(INVOCATION, NONCE_A, "drop-request", now, later, ",\"extra\":1"),
            arm(INVOCATION, NONCE_A, "drop-request", now, later, ",\"mode\":\"drop-request\""),
            arm(INVOCATION, NONCE_A, "drop-response", now, later, ",\"lookup_outage_seconds\":0"),
            arm(INVOCATION, NONCE_A, "drop-response", now, later, ",\"lookup_outage_seconds\":91"),
            arm(INVOCATION, NONCE_A, "drop-response", now, later, ""),
            arm(INVOCATION, NONCE_A, "drop-request", now, later, ",\"lookup_outage_seconds\":5"),
            arm(INVOCATION, NONCE_A, "drop-request", now, now.plusSeconds(121), ""),
            arm(INVOCATION, NONCE_A, "drop-request", now.minusSeconds(60), now, ""),
            arm(INVOCATION, NONCE_A, "redirect", now, later, ""),
            "{not json",
            arm(INVOCATION, NONCE_A, "drop-request", now, later, "") + "{}");
    for (String body : refused) {
      Files.writeString(dir.resolve("arm.json"), body);
      faults.poll();
      assertThat(proxy.armed()).as(body).isNull();
    }
    List<String> files = names(dir);
    assertThat(files.stream().filter(n -> n.startsWith("refused-"))).hasSize(refused.size());
    assertThat(files.stream().filter(n -> n.startsWith("accepted-"))).isEmpty();
    assertThat(files).noneMatch(n -> n.contains("evil") || n.contains(NONCE_A));
    assertThat(files).doesNotContain("arm.json");
    assertThat(outage.get()).isEqualTo(Instant.MIN);
  }

  @Test
  @Tag("LUW-D6c")
  void theHostRefusesAnotherArmWhileBusyFromItsOwnState(@TempDir Path dir) throws Exception {
    start();
    MovableClock clock = new MovableClock();
    AtomicReference<Instant> outage = new AtomicReference<>(Instant.MIN);
    DemoFaults faults = host(dir, clock, outage);
    Instant now = clock.instant();
    Files.writeString(
        dir.resolve("arm.json"),
        arm(
            INVOCATION,
            NONCE_A,
            "drop-response",
            now,
            now.plusSeconds(60),
            ",\"lookup_outage_seconds\":30"));
    faults.poll();
    assertThat(proxy.armed()).isNotNull();
    assertThat(dir.resolve("accepted-" + NONCE_A + ".json")).exists();
    // No status file exists: busy is the host's own state.
    Files.writeString(
        dir.resolve("arm.json"),
        arm(INVOCATION, NONCE_B, "drop-request", now, now.plusSeconds(60), ""));
    faults.poll();
    assertThat(proxy.armed().nonce()).isEqualTo(NONCE_A);
    assertThat(dir.resolve("accepted-" + NONCE_B + ".json")).doesNotExist();

    assertThat(send("POST")).as("dropped response: forwarded, answer withheld").isEmpty();
    assertThat(upstream).containsExactly("POST");
    assertThat(outage.get()).isEqualTo(now.plusSeconds(30));
    assertThat(dir.resolve("taken-" + NONCE_A + ".json")).exists();
    // The outage is active: still busy.
    Files.writeString(
        dir.resolve("arm.json"),
        arm(INVOCATION, NONCE_B, "drop-request", now, now.plusSeconds(60), ""));
    faults.poll();
    assertThat(proxy.armed()).isNull();
    clock.advance(Duration.ofSeconds(31));
    Instant later = clock.instant();
    Files.writeString(
        dir.resolve("arm.json"),
        arm(INVOCATION, NONCE_B, "drop-request", later, later.plusSeconds(60), ""));
    faults.poll();
    assertThat(proxy.armed().nonce()).isEqualTo(NONCE_B);
    assertThat(names(dir).stream().filter(n -> n.startsWith("refused-"))).hasSize(2);
    assertThat(
            Files.readString(
                dir.resolve(
                    names(dir).stream()
                        .filter(n -> n.startsWith("refused-"))
                        .findFirst()
                        .orElseThrow())))
        .contains("BUSY");
  }

  @Test
  @Tag("LUW-D6b")
  void theOutageIsEstablishedBeforeTheDroppedWriteIsForwarded(@TempDir Path dir) throws Exception {
    start();
    MovableClock clock = new MovableClock();
    AtomicReference<Instant> outage = new AtomicReference<>(Instant.MIN);
    AtomicReference<Instant> seenByProvider = new AtomicReference<>();
    onUpstream.set(() -> seenByProvider.set(outage.get()));
    DemoFaults faults = host(dir, clock, outage);
    Instant now = clock.instant();
    Files.writeString(
        dir.resolve("arm.json"),
        arm(
            INVOCATION,
            NONCE_A,
            "drop-response",
            now,
            now.plusSeconds(60),
            ",\"lookup_outage_seconds\":45"));
    faults.poll();
    assertThat(send("POST")).isEmpty();
    assertThat(seenByProvider.get())
        .as("the outage was in force when the provider received the write")
        .isEqualTo(now.plusSeconds(45));
    assertThat(Files.readString(dir.resolve("taken-" + NONCE_A + ".json")))
        .contains(now.plusSeconds(45).toString());
  }
}
