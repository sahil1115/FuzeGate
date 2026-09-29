package dev.fuzegate.adapters.transport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TenantId;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The constrained transport against in-process HTTP(S) fixtures on loopback (AT-NET-02, ADV-03):
 * validated resolution is the connected address (DNS rebinding re-checked per connection), private
 * and metadata addresses are refused unless registered, redirects are never followed and never get
 * the credential, proxy settings are ignored, TLS is verified (chain and hostname), responses are
 * bounded, and nothing but fixed paths and allowlisted headers can be sent.
 */
@Tag("AT-NET-02")
@Tag("ADV-03")
class ConstrainedTransportTest {

  private static final DestinationId ID = new DestinationId("dest-provider");
  private static final Duration SHORT = Duration.ofMillis(800);

  private final List<HttpServer> servers = new CopyOnWriteArrayList<>();
  private final List<String> seen = new CopyOnWriteArrayList<>();
  private final List<String> authorizations = new CopyOnWriteArrayList<>();

  @AfterEach
  void stop() {
    servers.forEach(s -> s.stop(0));
  }

  /** A handler: status, headers, body; and close the connection so every call reconnects. */
  private interface Reply {
    void answer(HttpExchange exchange) throws IOException;
  }

  private int serve(HttpServer server, Reply reply) {
    server.createContext(
        "/",
        exchange -> {
          seen.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
          authorizations.add(
              String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
          exchange.getResponseHeaders().add("Connection", "close");
          reply.answer(exchange);
          exchange.close();
        });
    server.start();
    servers.add(server);
    return server.getAddress().getPort();
  }

  private int http(Reply reply) throws IOException {
    return serve(
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0), reply);
  }

  private static Reply ok(String body) {
    return exchange -> {
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().add("ETag", "\"v1\"");
      exchange.sendResponseHeaders(200, bytes.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(bytes);
      }
    };
  }

  private static ApprovedDestination privateService(String host, int port, String... ranges) {
    return new ApprovedDestination(
        ID, "http", host, port, List.of(ranges).stream().map(Cidr::parse).toList(), List.of());
  }

  private static RequestPath path() {
    return RequestPath.of("provider", "v1", "tenants")
        .id(new TenantId("tenant-acme"))
        .fixed("orders")
        .id(new ResourceId("order-A-1"))
        .build();
  }

  private static HostResolver fixed(String... literals) {
    return host -> List.of(literals).stream().map(InetAddress::ofLiteral).toList();
  }

  @Test
  void aRegisteredPrivateServiceIsReachedWithTheCredentialAndNothingElse() throws IOException {
    int port = http(ok("{}"));
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            privateService("provider.test", port, "127.0.0.1/32"),
            () -> "synthetic-key",
            fixed("127.0.0.1"),
            SHORT,
            SHORT)) {
      TransportResult result = transport.get(path(), 1_024);
      assertThat(result).isInstanceOf(TransportResult.Answered.class);
      TransportResult.Answered answered = (TransportResult.Answered) result;
      assertThat(answered.status()).isEqualTo(200);
      assertThat(answered.etag()).contains("\"v1\"");
    }
    assertThat(seen).containsExactly("GET /provider/v1/tenants/tenant-acme/orders/order-A-1");
    assertThat(authorizations).containsExactly("Bearer synthetic-key");
  }

  @Test
  void unregisteredPrivateAndMetadataAddressesAreNeverConnected() throws IOException {
    int port = http(ok("{}"));
    record Case(String range, HostResolver resolver, String reason) {}
    List<Case> cases =
        List.of(
            new Case("10.96.100.12/32", fixed("127.0.0.1"), "PRIVATE_ADDRESS_NOT_REGISTERED"),
            new Case("127.0.0.1/32", fixed("169.254.169.254"), "METADATA_ADDRESS"),
            new Case("127.0.0.1/32", fixed("::ffff:169.254.169.254"), "METADATA_ADDRESS"),
            // One bad answer among good ones rejects the whole answer (no filtering).
            new Case("127.0.0.1/32", fixed("127.0.0.1", "169.254.169.254"), "METADATA_ADDRESS"),
            new Case("127.0.0.1/32", fixed("0.0.0.0"), "NON_ROUTABLE_ADDRESS"),
            new Case("127.0.0.1/32", fixed("8.8.8.8"), "PUBLIC_ADDRESS_FOR_PRIVATE_SERVICE"));
    for (Case c : cases) {
      try (ConstrainedTransport transport =
          new ConstrainedTransport(
              privateService("provider.test", port, c.range()),
              () -> "synthetic-key",
              c.resolver(),
              SHORT,
              SHORT)) {
        assertThat(transport.get(path(), 1_024))
            .as(c.reason())
            .isEqualTo(new TransportResult.NotSent(c.reason(), true));
      }
    }
    // A registered IP literal is still classified: loopback not registered is refused.
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            privateService("127.0.0.1", port, "10.96.100.12/32"),
            () -> "synthetic-key",
            fixed("10.96.100.12"),
            SHORT,
            SHORT)) {
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("PRIVATE_ADDRESS_NOT_REGISTERED", true));
    }
    assertThat(seen).isEmpty();
  }

  @Test
  void dnsRebindingIsCheckedAgainOnEveryNewConnection() throws IOException {
    int port = http(ok("{}"));
    Deque<String> answers = new ArrayDeque<>(List.of("127.0.0.1", "169.254.169.254", "10.0.0.7"));
    AtomicInteger lookups = new AtomicInteger();
    HostResolver rebinding =
        host -> {
          lookups.incrementAndGet();
          return List.of(InetAddress.ofLiteral(answers.isEmpty() ? "127.0.0.1" : answers.pop()));
        };
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            privateService("provider.test", port, "127.0.0.1/32"),
            () -> "synthetic-key",
            rebinding,
            SHORT,
            SHORT)) {
      assertThat(transport.get(path(), 1_024)).isInstanceOf(TransportResult.Answered.class);
      // The name now points at the metadata service, then at an unregistered private address.
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("METADATA_ADDRESS", true));
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("PRIVATE_ADDRESS_NOT_REGISTERED", true));
    }
    assertThat(lookups.get()).isEqualTo(3);
    assertThat(seen).hasSize(1);
  }

  @Test
  void redirectsAreNeverFollowedAndNeverReceiveTheCredential() throws IOException {
    int elsewhere = http(ok("{\"leak\":true}"));
    int port =
        http(
            exchange -> {
              exchange
                  .getResponseHeaders()
                  .add("Location", "http://127.0.0.1:" + elsewhere + "/provider/v1/x");
              exchange.sendResponseHeaders(307, -1);
            });
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            privateService("provider.test", port, "127.0.0.1/32"),
            () -> "synthetic-key",
            fixed("127.0.0.1"),
            SHORT,
            SHORT)) {
      assertThat(transport.get(path(), 1_024)).isEqualTo(new TransportResult.Redirected(307));
      assertThat(
              transport.post(
                  path(), Map.of(ProtocolHeader.IDEMPOTENCY_KEY, "fgk-" + "0".repeat(32)), 1_024))
          .isEqualTo(new TransportResult.Redirected(307));
    }
    // Only the approved destination was asked; the redirect target saw nothing.
    assertThat(seen).hasSize(2).allMatch(s -> s.endsWith("/orders/order-A-1"));
    assertThat(authorizations).containsOnly("Bearer synthetic-key");
  }

  @Test
  void proxySettingsAreIgnored() throws IOException {
    AtomicInteger proxied = new AtomicInteger();
    int proxyPort =
        http(
            exchange -> {
              proxied.incrementAndGet();
              exchange.sendResponseHeaders(502, -1);
            });
    int port = http(ok("{}"));
    Map<String, String> saved = new java.util.HashMap<>();
    for (String p :
        new String[] {
          "http.proxyHost",
          "http.proxyPort",
          "https.proxyHost",
          "https.proxyPort",
          "http.nonProxyHosts"
        }) {
      saved.put(p, System.getProperty(p));
    }
    try {
      System.setProperty("http.proxyHost", "127.0.0.1");
      System.setProperty("http.proxyPort", Integer.toString(proxyPort));
      System.setProperty("https.proxyHost", "127.0.0.1");
      System.setProperty("https.proxyPort", Integer.toString(proxyPort));
      System.setProperty("http.nonProxyHosts", "");
      try (ConstrainedTransport transport =
          new ConstrainedTransport(
              privateService("provider.test", port, "127.0.0.1/32"),
              () -> "synthetic-key",
              fixed("127.0.0.1"),
              SHORT,
              SHORT)) {
        TransportResult result = transport.get(path(), 1_024);
        assertThat(result).isInstanceOf(TransportResult.Answered.class);
        assertThat(((TransportResult.Answered) result).status()).isEqualTo(200);
      }
    } finally {
      saved.forEach(
          (k, v) -> {
            if (v == null) {
              System.clearProperty(k);
            } else {
              System.setProperty(k, v);
            }
          });
    }
    assertThat(proxied.get()).isZero();
  }

  @Test
  void responsesAreBoundedAndSlowAnswersAreUncertain() throws IOException {
    int port = http(ok("x".repeat(4_096)));
    int slow =
        http(
            exchange -> {
              try {
                Thread.sleep(2_500);
              } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
              }
              exchange.sendResponseHeaders(200, -1);
            });
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            privateService("provider.test", port, "127.0.0.1/32"),
            () -> "synthetic-key",
            fixed("127.0.0.1"),
            SHORT,
            SHORT)) {
      TransportResult.Answered big = (TransportResult.Answered) transport.get(path(), 1_024);
      assertThat(big.tooLarge()).isTrue();
      assertThat(big.body()).isEmpty();
    }
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            privateService("provider.test", slow, "127.0.0.1/32"),
            () -> "synthetic-key",
            fixed("127.0.0.1"),
            SHORT,
            SHORT)) {
      // The request may have been processed: a write here is UNKNOWN, never "no effect".
      assertThat(transport.post(path(), Map.of(), 1_024))
          .isInstanceOf(TransportResult.Uncertain.class);
    }
    // Nothing listening: refused before anything was sent.
    int closed;
    try (java.net.ServerSocket socket =
        new java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      closed = socket.getLocalPort();
    }
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            privateService("provider.test", closed, "127.0.0.1/32"),
            () -> "synthetic-key",
            fixed("127.0.0.1"),
            SHORT,
            SHORT)) {
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("CONNECT_FAILED", false));
    }
    HostResolver nothing =
        host -> {
          throw new UnknownHostException(host);
        };
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            privateService("provider.test", port, "127.0.0.1/32"),
            () -> "synthetic-key",
            nothing,
            SHORT,
            SHORT)) {
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("RESOLUTION_FAILED", false));
    }
  }

  @Test
  void tlsIsVerifiedForChainAndHostname(@TempDir Path dir) throws Exception {
    TestTls tls = TestTls.selfSigned(dir, "provider.test");
    HttpsServer server =
        HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.setHttpsConfigurator(new HttpsConfigurator(tls.serverContext));
    int port = serve(server, ok("{}"));
    List<Cidr> loopback = List.of(Cidr.parse("127.0.0.1/32"));
    // Pinned anchor + matching name: accepted.
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            new ApprovedDestination(ID, "https", "provider.test", port, loopback, tls.anchors()),
            () -> "synthetic-key",
            fixed("127.0.0.1"),
            Duration.ofSeconds(3),
            Duration.ofSeconds(3))) {
      assertThat(transport.get(path(), 1_024)).isInstanceOf(TransportResult.Answered.class);
    }
    // JDK trust store: the self-signed certificate is not trusted.
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            new ApprovedDestination(ID, "https", "provider.test", port, loopback, List.of()),
            () -> "synthetic-key",
            fixed("127.0.0.1"),
            Duration.ofSeconds(3),
            Duration.ofSeconds(3))) {
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("TLS_REJECTED", false));
    }
    // Trusted certificate but for another name: hostname verification fails.
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            new ApprovedDestination(ID, "https", "other.test", port, loopback, tls.anchors()),
            () -> "synthetic-key",
            fixed("127.0.0.1"),
            Duration.ofSeconds(3),
            Duration.ofSeconds(3))) {
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("TLS_REJECTED", false));
    }
    // Only the accepted connection reached the handler.
    assertThat(seen).hasSize(1);
    assertThat(authorizations).containsExactly("Bearer synthetic-key");
  }

  @Test
  void onlyFixedPathsAndAllowlistedHeadersCanBeSent() {
    for (String bad :
        new String[] {"../admin", "a/b", "%2e%2e", "x?y=1", "", "ÄBC", "http:", ".."}) {
      assertThatThrownBy(() -> RequestPath.of("provider").fixed(bad).build())
          .as(bad)
          .isInstanceOf(IllegalArgumentException.class);
    }
    assertThatThrownBy(() -> RequestPath.of("provider").query("Host", 1).build())
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> RequestPath.of("provider").queryCurrency("currency", "usd"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(
            RequestPath.of("provider", "v1")
                .id(new ResourceId("order-A-1"))
                .query("customers", List.of(new ResourceId("cust-A"), new ResourceId("cust-B")))
                .query("amount_minor", 100)
                .build()
                .rendered())
        .isEqualTo("/provider/v1/order-A-1?customers=cust-A,cust-B&amount_minor=100");
    for (String value : new String[] {"a\r\nX-Injected: 1", "a b", "", "é"}) {
      assertThatThrownBy(() -> ProtocolHeader.IF_MATCH.checked(value))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }
}
