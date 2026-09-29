package dev.fuzegate.adapters.transport;

import dev.fuzegate.contracts.model.DestinationId;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * One fixed, approved protected-system destination, from trusted executor configuration only
 * (ADR-0010). Agents never supply hosts, URLs, ports or paths.
 *
 * <ul>
 *   <li>{@code https} destinations are verified with the JDK trust store, or only with the pinned
 *       trust anchors when some are given, and always with hostname verification.
 *   <li>A destination with registered private ranges is a private service: every resolved address
 *       must be private and inside those ranges. Without registered ranges, only public addresses
 *       are allowed. Metadata and non-routable addresses are never allowed.
 *   <li>Plain {@code http} is accepted only for a registered private service (the executor further
 *       restricts it to DEV/CI).
 * </ul>
 *
 * @param id registered destination id
 * @param scheme {@code https} or {@code http}
 * @param host lower-case DNS name or IP literal
 * @param port port
 * @param privateRanges registered private ranges; empty for a public destination
 * @param trustAnchors pinned TLS trust anchors; empty means the JDK default trust store
 */
public record ApprovedDestination(
    DestinationId id,
    String scheme,
    String host,
    int port,
    List<Cidr> privateRanges,
    List<X509Certificate> trustAnchors) {

  private static final Pattern DNS_NAME =
      Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*");

  public ApprovedDestination {
    Objects.requireNonNull(id, "id");
    if (!"https".equals(scheme) && !"http".equals(scheme)) {
      throw new IllegalArgumentException("destination scheme must be https or http");
    }
    Objects.requireNonNull(host, "host");
    if (host.length() > 253
        || !(DNS_NAME.matcher(host).matches() || AddressClassifier.literal(host).isPresent())) {
      throw new IllegalArgumentException("destination host must be a lower-case DNS name or IP");
    }
    if (port < 1 || port > 65_535) {
      throw new IllegalArgumentException("destination port out of range");
    }
    privateRanges = List.copyOf(privateRanges);
    trustAnchors = List.copyOf(trustAnchors);
    if ("http".equals(scheme) && privateRanges.isEmpty()) {
      throw new IllegalArgumentException(
          "plain http is allowed only for a registered private service");
    }
    if ("http".equals(scheme) && !trustAnchors.isEmpty()) {
      throw new IllegalArgumentException("trust anchors require https");
    }
  }

  /**
   * Builds a destination from a configured base address. The address must be exactly
   * scheme://host[:port] with no user info, path, query or fragment.
   */
  public static ApprovedDestination fromBaseUrl(
      DestinationId id, String baseUrl, List<Cidr> privateRanges, List<X509Certificate> anchors) {
    URI uri = URI.create(baseUrl);
    String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    if (uri.getRawUserInfo() != null
        || uri.getHost() == null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null
        || !(uri.getRawPath() == null
            || uri.getRawPath().isEmpty()
            || "/".equals(uri.getRawPath()))) {
      throw new IllegalArgumentException("destination must be a plain scheme://host:port address");
    }
    String host = uri.getHost().toLowerCase(Locale.ROOT);
    if (host.startsWith("[") && host.endsWith("]")) {
      host = host.substring(1, host.length() - 1);
    }
    int port = uri.getPort() != -1 ? uri.getPort() : "https".equals(scheme) ? 443 : 80;
    return new ApprovedDestination(id, scheme, host, port, privateRanges, anchors);
  }

  /** Loads PEM trust anchors (certificates only) from a trusted configuration file. */
  public static List<X509Certificate> loadTrustAnchors(Path pem) throws IOException {
    try (InputStream in = Files.newInputStream(pem)) {
      List<X509Certificate> certificates =
          CertificateFactory.getInstance("X.509").generateCertificates(in).stream()
              .map(X509Certificate.class::cast)
              .toList();
      if (certificates.isEmpty() || certificates.size() > 16) {
        throw new IOException("trust anchor file must hold 1 to 16 certificates");
      }
      return certificates;
    } catch (CertificateException e) {
      throw new IOException("trust anchor file is not valid PEM", e);
    }
  }

  public boolean privateService() {
    return !privateRanges.isEmpty();
  }
}
