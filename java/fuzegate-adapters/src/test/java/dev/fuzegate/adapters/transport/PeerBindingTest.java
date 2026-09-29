package dev.fuzegate.adapters.transport;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TenantId;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.hc.client5.http.DnsResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 8 transport binding (AT-NET-02, INV-02, FS-05): the connection's real peer is checked
 * against the destination before any request byte is written, independently of the resolver; and a
 * credential that cannot be supplied means nothing is sent at all.
 */
@Tag("AT-NET-02")
@Tag("INV-02")
@Tag("FS-05")
class PeerBindingTest {

  private static final DestinationId ID = new DestinationId("dest-provider");
  private static final Duration SHORT = Duration.ofMillis(800);

  private final List<HttpServer> servers = new CopyOnWriteArrayList<>();
  private final List<String> seen = new CopyOnWriteArrayList<>();

  @AfterEach
  void stop() {
    servers.forEach(s -> s.stop(0));
  }

  private int server() throws IOException {
    HttpServer server =
        HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(
        "/",
        exchange -> {
          seen.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
          exchange.sendResponseHeaders(200, -1);
          exchange.close();
        });
    server.start();
    servers.add(server);
    return server.getAddress().getPort();
  }

  private static RequestPath path() {
    return RequestPath.of("provider", "v1", "tenants")
        .id(new TenantId("tenant-acme"))
        .fixed("orders")
        .id(new ResourceId("order-A-1"))
        .build();
  }

  /** A resolver that does NOT validate: it answers loopback for any host. */
  private static DnsResolver unvalidated() {
    return new DnsResolver() {
      @Override
      public InetAddress[] resolve(String host) {
        return new InetAddress[] {InetAddress.getLoopbackAddress()};
      }

      @Override
      public String resolveCanonicalHostname(String host) {
        return host;
      }
    };
  }

  @Test
  void thePeerIsCheckedEvenWhenTheResolverWouldAllowIt() throws IOException {
    int port = server();
    // The destination registers only 10.96.100.12; a defective resolver hands out loopback, the
    // socket connects, and the peer binding refuses before the request is written.
    ApprovedDestination destination =
        new ApprovedDestination(
            ID, "http", "provider.test", port, List.of(Cidr.parse("10.96.100.12/32")), List.of());
    try (ConstrainedTransport transport =
        new ConstrainedTransport(destination, () -> "synthetic-key", unvalidated(), SHORT, SHORT)) {
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("PEER_PRIVATE_ADDRESS_NOT_REGISTERED", true));
      assertThat(
              transport.post(
                  path(), java.util.Map.of(ProtocolHeader.IDEMPOTENCY_KEY, "fgk-1"), 1_024))
          .isEqualTo(new TransportResult.NotSent("PEER_PRIVATE_ADDRESS_NOT_REGISTERED", true));
    }
    assertThat(seen).isEmpty();

    // The same defective resolver with the peer registered: the request goes through.
    ApprovedDestination registered =
        new ApprovedDestination(
            ID, "http", "provider.test", port, List.of(Cidr.parse("127.0.0.1/32")), List.of());
    try (ConstrainedTransport transport =
        new ConstrainedTransport(registered, () -> "synthetic-key", unvalidated(), SHORT, SHORT)) {
      assertThat(transport.get(path(), 1_024)).isInstanceOf(TransportResult.Answered.class);
    }
    assertThat(seen).hasSize(1);
  }

  @Test
  void peerRulesCoverAddressClassRangeAndPort() {
    ApprovedDestination destination =
        new ApprovedDestination(
            ID, "http", "provider.test", 8090, List.of(Cidr.parse("127.0.0.1/32")), List.of());
    InetAddress loopback = InetAddress.getLoopbackAddress();
    assertThat(PeerBindingOperator.rejection(destination, new InetSocketAddress(loopback, 8090)))
        .isEmpty();
    assertThat(PeerBindingOperator.rejection(destination, new InetSocketAddress(loopback, 8091)))
        .contains("PEER_PORT_MISMATCH");
    assertThat(
            PeerBindingOperator.rejection(
                destination, new InetSocketAddress(InetAddress.ofLiteral("169.254.169.254"), 8090)))
        .contains("PEER_METADATA_ADDRESS");
    assertThat(
            PeerBindingOperator.rejection(
                destination, new InetSocketAddress(InetAddress.ofLiteral("10.0.0.9"), 8090)))
        .contains("PEER_PRIVATE_ADDRESS_NOT_REGISTERED");
    assertThat(
            PeerBindingOperator.rejection(
                destination, new InetSocketAddress(InetAddress.ofLiteral("8.8.8.8"), 8090)))
        .contains("PEER_PUBLIC_ADDRESS_FOR_PRIVATE_SERVICE");
    assertThat(
            PeerBindingOperator.rejection(
                destination, InetSocketAddress.createUnresolved("provider.test", 8090)))
        .contains("PEER_ADDRESS_UNKNOWN");
    assertThat(PeerBindingOperator.rejection(destination, new SocketAddress() {}))
        .contains("PEER_ADDRESS_UNKNOWN");
    assertThat(PeerBindingOperator.rejection(destination, null)).contains("PEER_ADDRESS_UNKNOWN");
  }

  @Test
  void noCredentialMeansNothingIsSent() throws IOException {
    int port = server();
    ApprovedDestination destination =
        new ApprovedDestination(
            ID, "http", "provider.test", port, List.of(Cidr.parse("127.0.0.1/32")), List.of());
    AtomicInteger asked = new AtomicInteger();
    DestinationCredential unavailable =
        () -> {
          asked.incrementAndGet();
          throw new CredentialUnavailableException("CREDENTIAL_STORE_UNAVAILABLE");
        };
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            destination,
            unavailable,
            host -> List.of(InetAddress.getLoopbackAddress()),
            SHORT,
            SHORT)) {
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("CREDENTIAL_UNAVAILABLE", false));
      assertThat(
              transport.post(
                  path(), java.util.Map.of(ProtocolHeader.IDEMPOTENCY_KEY, "fgk-1"), 1_024))
          .isEqualTo(new TransportResult.NotSent("CREDENTIAL_UNAVAILABLE", false));
    }
    // A credential that would smuggle a header is refused the same way.
    try (ConstrainedTransport transport =
        new ConstrainedTransport(
            destination,
            () -> "key\r\nX-Injected: 1",
            host -> List.of(InetAddress.getLoopbackAddress()),
            SHORT,
            SHORT)) {
      assertThat(transport.get(path(), 1_024))
          .isEqualTo(new TransportResult.NotSent("CREDENTIAL_INVALID", false));
    }
    assertThat(asked.get()).isEqualTo(2);
    assertThat(seen).isEmpty();
  }
}
