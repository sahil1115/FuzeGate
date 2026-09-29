package dev.fuzegate.adapters.transport;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Classifies resolved addresses by their raw bytes, never by a textual form, so alternative
 * spellings (decimal, octal, IPv4-mapped IPv6, NAT64) cannot disguise a private or metadata target.
 * Link-local space is treated as metadata as a whole: cloud and container metadata services live
 * there.
 */
public final class AddressClassifier {

  private AddressClassifier() {}

  public static AddressClass classify(InetAddress address) {
    byte[] b = address.getAddress();
    if (address instanceof Inet4Address) {
      return classifyV4(b);
    }
    if (address instanceof Inet6Address) {
      return classifyV6(b);
    }
    return AddressClass.NON_ROUTABLE;
  }

  private static AddressClass classifyV4(byte[] b) {
    int a0 = b[0] & 0xff;
    int a1 = b[1] & 0xff;
    int a2 = b[2] & 0xff;
    int a3 = b[3] & 0xff;
    if (a0 == 169 && a1 == 254) {
      return AddressClass.METADATA;
    }
    if ((a0 == 100 && a1 == 100 && a2 == 100 && a3 == 200)
        || (a0 == 168 && a1 == 63 && a2 == 129 && a3 == 16)) {
      // Alibaba Cloud metadata; Azure WireServer.
      return AddressClass.METADATA;
    }
    if (a0 == 0
        || a0 >= 224
        || (a0 == 192 && a1 == 0 && a2 == 0)
        || (a0 == 192 && a1 == 0 && a2 == 2)
        || (a0 == 192 && a1 == 88 && a2 == 99)
        || (a0 == 198 && (a1 == 18 || a1 == 19))
        || (a0 == 198 && a1 == 51 && a2 == 100)
        || (a0 == 203 && a1 == 0 && a2 == 113)) {
      return AddressClass.NON_ROUTABLE;
    }
    if (a0 == 10
        || a0 == 127
        || (a0 == 172 && a1 >= 16 && a1 <= 31)
        || (a0 == 192 && a1 == 168)
        || (a0 == 100 && a1 >= 64 && a1 <= 127)) {
      return AddressClass.PRIVATE;
    }
    return AddressClass.PUBLIC;
  }

  private static AddressClass classifyV6(byte[] b) {
    if (allZero(b, 0, 10) && (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff) {
      return classifyV4(new byte[] {b[12], b[13], b[14], b[15]}); // IPv4-mapped
    }
    if (allZero(b, 0, 15) && b[15] == 1) {
      return AddressClass.PRIVATE; // ::1 loopback
    }
    if (allZero(b, 0, 12)) {
      return AddressClass.NON_ROUTABLE; // :: and deprecated IPv4-compatible forms
    }
    int w0 = ((b[0] & 0xff) << 8) | (b[1] & 0xff);
    int w1 = ((b[2] & 0xff) << 8) | (b[3] & 0xff);
    if (w0 == 0x0064 && w1 == 0xff9b && allZero(b, 4, 12)) {
      return classifyV4(new byte[] {b[12], b[13], b[14], b[15]}); // NAT64 well-known prefix
    }
    if (w0 == 0xfd00
        && w1 == 0x0ec2
        && allZero(b, 4, 14)
        && (b[14] & 0xff) == 0x02
        && (b[15] & 0xff) == 0x54) {
      return AddressClass.METADATA; // AWS IMDS over IPv6 (fd00:ec2::254)
    }
    if ((w0 & 0xffc0) == 0xfe80) {
      return AddressClass.METADATA; // link-local
    }
    if ((w0 & 0xff00) == 0xff00
        || w0 == 0x2002
        || (w0 == 0x2001 && w1 == 0x0000)
        || (w0 == 0x2001 && w1 == 0x0db8)
        || (w0 == 0x0064 && w1 == 0xff9b)
        || (w0 == 0x0100 && allZero(b, 2, 8))
        || (w0 & 0xffc0) == 0xfec0) {
      // multicast, 6to4, Teredo, documentation, local-use NAT64, discard, site-local
      return AddressClass.NON_ROUTABLE;
    }
    if ((w0 & 0xfe00) == 0xfc00) {
      return AddressClass.PRIVATE; // unique local
    }
    if ((w0 & 0xe000) != 0x2000) {
      return AddressClass.NON_ROUTABLE; // outside global unicast 2000::/3
    }
    return AddressClass.PUBLIC;
  }

  private static boolean allZero(byte[] b, int from, int to) {
    for (int i = from; i < to; i++) {
      if (b[i] != 0) {
        return false;
      }
    }
    return true;
  }

  /**
   * Parses an IP literal without any DNS lookup, or returns null if the text is not a strict
   * literal. Only dotted-quad IPv4 with four decimal parts and bracket-free IPv6 are accepted;
   * shortened, octal and hexadecimal IPv4 spellings are not literals here.
   */
  static Optional<InetAddress> literal(String text) {
    if (DOTTED_QUAD.matcher(text).matches()
        || (text.indexOf(':') >= 0 && IPV6_CHARS.matcher(text).matches())) {
      try {
        return Optional.of(InetAddress.ofLiteral(text));
      } catch (IllegalArgumentException e) {
        return Optional.empty();
      }
    }
    return Optional.empty();
  }

  private static final String OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
  private static final Pattern DOTTED_QUAD = Pattern.compile(OCTET + "(\\." + OCTET + "){3}");
  private static final Pattern IPV6_CHARS = Pattern.compile("[0-9a-fA-F:.]{2,45}");
}
