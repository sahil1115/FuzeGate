package dev.fuzegate.adapters.transport;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

/**
 * Name resolution used by the constrained transport. Production uses the system resolver; tests
 * substitute a resolver that changes its answers to model DNS rebinding.
 */
@FunctionalInterface
public interface HostResolver {

  HostResolver SYSTEM = host -> List.of(InetAddress.getAllByName(host));

  List<InetAddress> resolve(String host) throws UnknownHostException;
}
