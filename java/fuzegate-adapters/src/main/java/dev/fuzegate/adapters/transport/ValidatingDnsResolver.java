package dev.fuzegate.adapters.transport;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.apache.hc.client5.http.DnsResolver;

/**
 * The only resolver the transport's connection manager uses. The addresses it returns are the
 * addresses the connection is opened to, so an address that was validated is the address connected
 * to: a later DNS answer (rebinding) goes through this validation again on every new connection.
 * Every answer must be allowed; one disallowed address rejects the whole answer rather than being
 * filtered out.
 */
final class ValidatingDnsResolver implements DnsResolver {

  static final int MAX_ADDRESSES = 16;

  private final ApprovedDestination destination;
  private final HostResolver resolver;

  ValidatingDnsResolver(ApprovedDestination destination, HostResolver resolver) {
    this.destination = destination;
    this.resolver = resolver;
  }

  @Override
  public InetAddress[] resolve(String host) throws UnknownHostException {
    return validated(host).toArray(InetAddress[]::new);
  }

  @Override
  public List<InetSocketAddress> resolve(String host, int port) throws UnknownHostException {
    return validated(host).stream().map(a -> new InetSocketAddress(a, port)).toList();
  }

  @Override
  public String resolveCanonicalHostname(String host) throws UnknownHostException {
    // No reverse lookups: the approved name is the only name.
    validated(host);
    return destination.host();
  }

  List<InetAddress> validated(String host) throws UnknownHostException {
    if (!destination.host().equals(host.toLowerCase(Locale.ROOT))) {
      throw new DestinationRejectedException("HOST_NOT_APPROVED");
    }
    Optional<InetAddress> literal = AddressClassifier.literal(destination.host());
    List<InetAddress> addresses =
        literal.isPresent() ? List.of(literal.get()) : resolver.resolve(destination.host());
    if (addresses.isEmpty()) {
      throw new UnknownHostException("no addresses");
    }
    if (addresses.size() > MAX_ADDRESSES) {
      throw new DestinationRejectedException("TOO_MANY_ADDRESSES");
    }
    for (InetAddress address : addresses) {
      Optional<String> rejection = rejection(destination, address);
      if (rejection.isPresent()) {
        throw new DestinationRejectedException(rejection.get());
      }
    }
    return List.copyOf(addresses);
  }

  /** Why an address is not allowed for a destination; empty if it is allowed. */
  static Optional<String> rejection(ApprovedDestination destination, InetAddress address) {
    return switch (AddressClassifier.classify(address)) {
      case METADATA -> Optional.of("METADATA_ADDRESS");
      case NON_ROUTABLE -> Optional.of("NON_ROUTABLE_ADDRESS");
      case PUBLIC ->
          destination.privateService()
              ? Optional.of("PUBLIC_ADDRESS_FOR_PRIVATE_SERVICE")
              : Optional.empty();
      case PRIVATE ->
          destination.privateRanges().stream().anyMatch(r -> r.contains(address))
              ? Optional.empty()
              : Optional.of("PRIVATE_ADDRESS_NOT_REGISTERED");
    };
  }
}
