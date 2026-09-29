package dev.fuzegate.adapters.transport;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.file.Path;
import java.util.Optional;
import org.apache.hc.client5.http.io.HttpClientConnectionOperator;
import org.apache.hc.client5.http.io.ManagedHttpClientConnection;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.io.SocketConfig;
import org.apache.hc.core5.http.protocol.HttpContext;
import org.apache.hc.core5.io.CloseMode;
import org.apache.hc.core5.net.NamedEndpoint;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;

/**
 * Binds the approved destination to the actual network connection (ADR-0010, Phase 8). After the
 * socket is connected (and, for https, after the TLS handshake with hostname verification) and
 * before any request byte is written, the connection's real peer address is checked against the
 * destination policy: an allowed address class, a registered private range for a private service,
 * and the destination's port. A mismatch closes the connection and fails as {@link
 * DestinationRejectedException}, which the transport reports as not sent.
 *
 * <p>The validating resolver already makes the validated addresses the only ones the connection
 * manager can connect to; this check is independent of it, so a resolver or routing defect cannot
 * silently send to an address the destination does not allow.
 */
final class PeerBindingOperator implements HttpClientConnectionOperator {

  private final HttpClientConnectionOperator delegate;
  private final ApprovedDestination destination;

  PeerBindingOperator(HttpClientConnectionOperator delegate, ApprovedDestination destination) {
    this.delegate = delegate;
    this.destination = destination;
  }

  @Override
  public void connect(
      ManagedHttpClientConnection conn,
      HttpHost host,
      InetSocketAddress localAddress,
      TimeValue connectTimeout,
      SocketConfig socketConfig,
      HttpContext context)
      throws IOException {
    delegate.connect(conn, host, localAddress, connectTimeout, socketConfig, context);
    bind(conn);
  }

  @Override
  public void connect(
      ManagedHttpClientConnection conn,
      HttpHost host,
      NamedEndpoint endpointName,
      InetSocketAddress localAddress,
      Timeout connectTimeout,
      SocketConfig socketConfig,
      Object attachment,
      HttpContext context)
      throws IOException {
    delegate.connect(
        conn, host, endpointName, localAddress, connectTimeout, socketConfig, attachment, context);
    bind(conn);
  }

  @Override
  public void connect(
      ManagedHttpClientConnection conn,
      HttpHost host,
      NamedEndpoint endpointName,
      Path unixDomainSocket,
      InetSocketAddress localAddress,
      Timeout connectTimeout,
      SocketConfig socketConfig,
      Object attachment,
      HttpContext context)
      throws IOException {
    // The connection manager uses this overload for every connection, with no socket path for
    // TCP. Unix-domain sockets are never an approved destination.
    if (unixDomainSocket != null) {
      conn.close(CloseMode.IMMEDIATE);
      throw new DestinationRejectedException("UNIX_SOCKET_REFUSED");
    }
    delegate.connect(
        conn,
        host,
        endpointName,
        null,
        localAddress,
        connectTimeout,
        socketConfig,
        attachment,
        context);
    bind(conn);
  }

  @Override
  public void upgrade(ManagedHttpClientConnection conn, HttpHost host, HttpContext context)
      throws IOException {
    // No proxy tunnels exist, so there is never a connection to upgrade.
    conn.close(CloseMode.IMMEDIATE);
    throw new DestinationRejectedException("UPGRADE_REFUSED");
  }

  @Override
  public void upgrade(
      ManagedHttpClientConnection conn,
      HttpHost host,
      NamedEndpoint endpointName,
      Object attachment,
      HttpContext context)
      throws IOException {
    conn.close(CloseMode.IMMEDIATE);
    throw new DestinationRejectedException("UPGRADE_REFUSED");
  }

  private void bind(ManagedHttpClientConnection conn) throws DestinationRejectedException {
    Optional<String> rejection = rejection(destination, conn.getRemoteAddress());
    if (rejection.isPresent()) {
      conn.close(CloseMode.IMMEDIATE);
      throw new DestinationRejectedException(rejection.get());
    }
  }

  /** Why a connected peer is not the approved destination; empty if it is. */
  static Optional<String> rejection(ApprovedDestination destination, SocketAddress peer) {
    if (!(peer instanceof InetSocketAddress inet) || inet.getAddress() == null) {
      return Optional.of("PEER_ADDRESS_UNKNOWN");
    }
    if (inet.getPort() != destination.port()) {
      return Optional.of("PEER_PORT_MISMATCH");
    }
    return ValidatingDnsResolver.rejection(destination, inet.getAddress())
        .map(reason -> "PEER_" + reason);
  }
}
