package dev.fuzegate.adapters.transport;

import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.UnknownHostException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.TrustManagerFactory;
import org.apache.hc.client5.http.ConnectTimeoutException;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.SchemePortResolver;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.DefaultSchemePortResolver;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManager;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.impl.routing.DefaultRoutePlanner;
import org.apache.hc.client5.http.io.HttpClientConnectionOperator;
import org.apache.hc.client5.http.ssl.ClientTlsStrategyBuilder;
import org.apache.hc.client5.http.ssl.HostnameVerificationPolicy;
import org.apache.hc.client5.http.ssl.HttpsSupport;
import org.apache.hc.client5.http.ssl.TlsSocketStrategy;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.message.BasicClassicHttpRequest;
import org.apache.hc.core5.http.ssl.TLS;
import org.apache.hc.core5.io.CloseMode;
import org.apache.hc.core5.util.Timeout;

/**
 * The constrained transport (ADR-0010, AT-NET-02). One instance serves exactly one approved
 * destination:
 *
 * <ul>
 *   <li>fixed scheme, host and port from trusted configuration; requests carry only a {@link
 *       RequestPath} and allowlisted {@link ProtocolHeader}s;
 *   <li>every connection resolves through {@link ValidatingDnsResolver}, so the validated address
 *       is the connected address (DNS rebinding is re-checked on every new connection);
 *   <li>every new connection's actual peer address is checked against the destination policy after
 *       connecting and before any request byte is written ({@link PeerBindingOperator});
 *   <li>private, metadata and non-routable addresses are refused unless the destination registered
 *       that private range; metadata is refused always;
 *   <li>TLS 1.3/1.2 with certificate and hostname verification (JDK trust store or pinned anchors);
 *   <li>no proxy of any kind (system properties and proxy environment variables are ignored), no
 *       redirects, no automatic retries, no cookies, no authentication caching, no content
 *       decompression, bounded connect/response time and bounded response bytes;
 *   <li>the credential goes only to this destination and is never re-sent after a redirect. It is
 *       fetched from the credential provider for each request; when the provider cannot supply one,
 *       nothing is sent ({@code CREDENTIAL_UNAVAILABLE}), and there is no fallback.
 * </ul>
 */
public final class ConstrainedTransport implements AutoCloseable {

  public static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);

  /** The largest text body a request may carry (the reply sink's rendered cap). */
  public static final int MAX_TEXT_BODY = 8 * 1024;

  public static final Duration RESPONSE_TIMEOUT = Duration.ofSeconds(5);
  static final int MAX_ERROR_BYTES = 1_024;
  private static final Pattern CREDENTIAL_FORM = Pattern.compile("[\\x21-\\x7e]{1,4096}");

  private final ApprovedDestination destination;
  private final DestinationCredential credential;
  private final CloseableHttpClient http;
  private final HttpHost target;

  public ConstrainedTransport(ApprovedDestination destination, DestinationCredential credential) {
    this(destination, credential, HostResolver.SYSTEM, CONNECT_TIMEOUT, RESPONSE_TIMEOUT);
  }

  public ConstrainedTransport(
      ApprovedDestination destination,
      DestinationCredential credential,
      HostResolver resolver,
      Duration connectTimeout,
      Duration responseTimeout) {
    this(
        destination,
        credential,
        new ValidatingDnsResolver(Objects.requireNonNull(destination, "destination"), resolver),
        connectTimeout,
        responseTimeout);
  }

  /**
   * Creates a transport whose connection manager uses {@code dnsResolver} directly. Only tests use
   * it, with a resolver that does not validate, to show that the peer binding alone refuses an
   * address the destination does not allow.
   */
  ConstrainedTransport(
      ApprovedDestination destination,
      DestinationCredential credential,
      DnsResolver dnsResolver,
      Duration connectTimeout,
      Duration responseTimeout) {
    this.destination = Objects.requireNonNull(destination, "destination");
    this.credential = Objects.requireNonNull(credential, "credential");
    this.target = new HttpHost(destination.scheme(), destination.host(), destination.port());
    PoolingHttpClientConnectionManager connections =
        new PeerBoundConnections(destination)
            .setDnsResolver(dnsResolver)
            .setTlsSocketStrategy(
                ClientTlsStrategyBuilder.create()
                    .setSslContext(sslContext(destination))
                    .setTlsVersions(TLS.V_1_3, TLS.V_1_2)
                    .setHostVerificationPolicy(HostnameVerificationPolicy.BOTH)
                    .setHostnameVerifier(HttpsSupport.getDefaultHostnameVerifier())
                    .buildClassic())
            .setDefaultConnectionConfig(
                ConnectionConfig.custom()
                    .setConnectTimeout(Timeout.of(connectTimeout))
                    .setSocketTimeout(Timeout.of(responseTimeout))
                    .build())
            .setMaxConnTotal(8)
            .setMaxConnPerRoute(8)
            .build();
    this.http =
        HttpClients.custom()
            .setConnectionManager(connections)
            .setRoutePlanner(new DefaultRoutePlanner(DefaultSchemePortResolver.INSTANCE))
            .disableRedirectHandling()
            .disableAutomaticRetries()
            .disableCookieManagement()
            .disableAuthCaching()
            .disableContentCompression()
            .disableConnectionState()
            .disableDefaultUserAgent()
            .setDefaultRequestConfig(
                RequestConfig.custom()
                    .setRedirectsEnabled(false)
                    .setAuthenticationEnabled(false)
                    .setExpectContinueEnabled(false)
                    .setProtocolUpgradeEnabled(false)
                    .setConnectionRequestTimeout(Timeout.of(connectTimeout))
                    .setResponseTimeout(Timeout.of(responseTimeout))
                    .build())
            .build();
  }

  public ApprovedDestination destination() {
    return destination;
  }

  public TransportResult get(RequestPath path, int maxBytes) {
    return send("GET", path, Map.of(), null, maxBytes);
  }

  public TransportResult post(RequestPath path, Map<ProtocolHeader, String> headers, int maxBytes) {
    return send("POST", path, headers, null, maxBytes);
  }

  /**
   * A POST with a plain UTF-8 text body of at most {@link #MAX_TEXT_BODY} bytes and the fixed
   * content type {@code text/plain; charset=utf-8} (Phase 12, the reply sink). The adapter builds
   * the body from a fully checked, buffered message; nothing here streams, and a body over the cap
   * is not sent at all.
   */
  public TransportResult postText(
      RequestPath path, Map<ProtocolHeader, String> headers, byte[] utf8, int maxBytes) {
    if (utf8 == null || utf8.length == 0 || utf8.length > MAX_TEXT_BODY) {
      return new TransportResult.NotSent("BODY_REFUSED", false);
    }
    return send("POST", path, headers, utf8.clone(), maxBytes);
  }

  private TransportResult send(
      String method,
      RequestPath path,
      Map<ProtocolHeader, String> headers,
      byte[] textBody,
      int maxBytes) {
    ClassicHttpRequest request = new BasicClassicHttpRequest(method, target, path.rendered());
    if (textBody != null) {
      request.setEntity(
          new org.apache.hc.core5.http.io.entity.ByteArrayEntity(
              textBody,
              org.apache.hc.core5.http.ContentType.create(
                  "text/plain", java.nio.charset.StandardCharsets.UTF_8)));
    }
    for (Map.Entry<ProtocolHeader, String> header : headers.entrySet()) {
      request.setHeader(header.getKey().headerName(), header.getKey().checked(header.getValue()));
    }
    String bearer;
    try {
      bearer = credential.bearerToken();
    } catch (RuntimeException e) {
      // Any provider failure (including CredentialUnavailableException) means no request at all.
      return new TransportResult.NotSent("CREDENTIAL_UNAVAILABLE", false);
    }
    if (bearer == null || !CREDENTIAL_FORM.matcher(bearer).matches()) {
      return new TransportResult.NotSent("CREDENTIAL_INVALID", false);
    }
    request.setHeader("Authorization", "Bearer " + bearer);
    request.setHeader("Accept", "application/json");
    try (ClassicHttpResponse response = http.executeOpen(target, request, null)) {
      int status = response.getCode();
      HttpEntity entity = response.getEntity();
      if (status >= 300 && status <= 399) {
        return new TransportResult.Redirected(status);
      }
      int bound = status >= 200 && status <= 299 ? maxBytes : MAX_ERROR_BYTES;
      byte[] body = new byte[0];
      boolean tooLarge = false;
      if (entity != null) {
        try (InputStream in = entity.getContent()) {
          byte[] read = in.readNBytes(bound + 1);
          tooLarge = read.length > bound;
          body = tooLarge ? new byte[0] : read;
        }
      }
      Header etag = response.getFirstHeader("ETag");
      return new TransportResult.Answered(
          status, body, tooLarge, Optional.ofNullable(etag).map(Header::getValue));
    } catch (DestinationRejectedException e) {
      return new TransportResult.NotSent(e.reason(), true);
    } catch (UnknownHostException e) {
      return new TransportResult.NotSent("RESOLUTION_FAILED", false);
    } catch (ConnectException | ConnectTimeoutException | NoRouteToHostException e) {
      // HttpHostConnectException is a ConnectException: refused before any byte was sent.
      return new TransportResult.NotSent("CONNECT_FAILED", false);
    } catch (SSLHandshakeException | SSLPeerUnverifiedException e) {
      // Chain or hostname verification failed before the request was written.
      return new TransportResult.NotSent("TLS_REJECTED", false);
    } catch (IOException e) {
      return new TransportResult.Uncertain("TRANSPORT_FAILED_AFTER_CONNECT");
    }
  }

  @Override
  public void close() {
    http.close(CloseMode.GRACEFUL);
  }

  /** A connection manager builder whose connection operator binds the peer (Phase 8). */
  private static final class PeerBoundConnections
      extends PoolingHttpClientConnectionManagerBuilder {

    private final ApprovedDestination destination;

    PeerBoundConnections(ApprovedDestination destination) {
      this.destination = destination;
    }

    @Override
    protected HttpClientConnectionOperator createConnectionOperator(
        SchemePortResolver schemePortResolver,
        DnsResolver dnsResolver,
        TlsSocketStrategy tlsSocketStrategy) {
      return new PeerBindingOperator(
          super.createConnectionOperator(schemePortResolver, dnsResolver, tlsSocketStrategy),
          destination);
    }
  }

  private static SSLContext sslContext(ApprovedDestination destination) {
    try {
      SSLContext context = SSLContext.getInstance("TLS");
      if (destination.trustAnchors().isEmpty()) {
        context.init(null, null, null);
        return context;
      }
      KeyStore anchors = KeyStore.getInstance(KeyStore.getDefaultType());
      anchors.load(null, null);
      int i = 0;
      for (X509Certificate certificate : destination.trustAnchors()) {
        anchors.setCertificateEntry("anchor-" + i++, certificate);
      }
      TrustManagerFactory trust =
          TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      trust.init(anchors);
      context.init(null, trust.getTrustManagers(), null);
      return context;
    } catch (GeneralSecurityException | IOException e) {
      throw new IllegalStateException("TLS context could not be built", e);
    }
  }
}
