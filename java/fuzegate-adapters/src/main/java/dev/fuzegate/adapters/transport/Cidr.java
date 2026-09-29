package dev.fuzegate.adapters.transport;

import java.net.InetAddress;
import java.util.Arrays;

/**
 * An explicitly registered private address range of one destination. Only ranges inside private
 * space are accepted, never metadata or public space, and never wider than a /8 (IPv4) or /48
 * (IPv6); host bits must be zero so the written range is the range enforced.
 *
 * @param network network address
 * @param prefixLength prefix length
 */
public record Cidr(InetAddress network, int prefixLength) {

  public Cidr {
    byte[] bytes = network.getAddress();
    int bits = bytes.length * 8;
    int minimum = bytes.length == 4 ? 8 : 48;
    if (prefixLength < minimum || prefixLength > bits) {
      throw new IllegalArgumentException("private range prefix must be /" + minimum + " or longer");
    }
    if (!Arrays.equals(mask(bytes, prefixLength), bytes)) {
      throw new IllegalArgumentException("private range must not have host bits set");
    }
    if (AddressClassifier.classify(network) != AddressClass.PRIVATE) {
      throw new IllegalArgumentException("only private address space can be registered");
    }
  }

  /** Parses {@code a.b.c.d/n} or {@code ipv6/n}; no host names, no shortened IPv4 forms. */
  public static Cidr parse(String text) {
    int slash = text.indexOf('/');
    if (slash <= 0 || slash != text.lastIndexOf('/')) {
      throw new IllegalArgumentException("private range must be address/prefix");
    }
    String prefix = text.substring(slash + 1);
    if (!prefix.matches("[0-9]{1,3}")) {
      throw new IllegalArgumentException("private range prefix must be decimal");
    }
    InetAddress address =
        AddressClassifier.literal(text.substring(0, slash))
            .orElseThrow(() -> new IllegalArgumentException("private range must be an IP literal"));
    return new Cidr(address, Integer.parseInt(prefix));
  }

  public boolean contains(InetAddress address) {
    byte[] candidate = address.getAddress();
    byte[] base = network.getAddress();
    return candidate.length == base.length && Arrays.equals(mask(candidate, prefixLength), base);
  }

  private static byte[] mask(byte[] bytes, int prefixLength) {
    byte[] out = bytes.clone();
    for (int i = 0; i < out.length; i++) {
      int keep = Math.max(0, Math.min(8, prefixLength - i * 8));
      out[i] = (byte) (out[i] & (0xff << (8 - keep)));
    }
    return out;
  }

  @Override
  public String toString() {
    return network.getHostAddress() + "/" + prefixLength;
  }
}
