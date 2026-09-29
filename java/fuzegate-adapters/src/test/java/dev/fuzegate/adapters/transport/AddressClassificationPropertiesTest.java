package dev.fuzegate.adapters.transport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.fuzegate.contracts.model.DestinationId;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint B1: URL and address classification (AT-NET-02, ADV-03) against an independent oracle:
 * a table of IANA special-purpose prefixes, matched as bit prefixes, with metadata taking
 * precedence over non-routable over private. Every IPv4 /16 is classified with boundary host bytes,
 * together with its IPv4-mapped and NAT64 disguises; random IPv6 addresses are drawn inside and
 * next to every special-purpose prefix. Base URLs are accepted only as plain scheme://host:port.
 */
@Tag("AT-NET-02")
@Tag("ADV-03")
class AddressClassificationPropertiesTest {

  private record Prefix(BigInteger network, int length, int bits, AddressClass kind) {
    boolean contains(BigInteger address) {
      BigInteger mask =
          BigInteger.ONE.shiftLeft(length).subtract(BigInteger.ONE).shiftLeft(bits - length);
      return address.and(mask).equals(network.and(mask));
    }
  }

  private static Prefix v4(String cidr, AddressClass kind) {
    int slash = cidr.indexOf('/');
    return new Prefix(
        value(cidr.substring(0, slash)), Integer.parseInt(cidr.substring(slash + 1)), 32, kind);
  }

  private static Prefix v6(String cidr, AddressClass kind) {
    int slash = cidr.indexOf('/');
    return new Prefix(
        value(cidr.substring(0, slash)), Integer.parseInt(cidr.substring(slash + 1)), 128, kind);
  }

  /**
   * The numeric value of a literal. The JDK turns IPv4-mapped IPv6 literals into IPv4 addresses, so
   * those are rebuilt explicitly as ::ffff:a.b.c.d.
   */
  private static BigInteger value(String literal) {
    InetAddress parsed = InetAddress.ofLiteral(literal);
    BigInteger v = new BigInteger(1, parsed.getAddress());
    return literal.indexOf(':') >= 0 && parsed.getAddress().length == 4
        ? BigInteger.valueOf(0xffffL).shiftLeft(32).or(v)
        : v;
  }

  /** IPv4 special-purpose space, in precedence order (first match wins). */
  private static final List<Prefix> V4 =
      List.of(
          v4("169.254.0.0/16", AddressClass.METADATA),
          v4("100.100.100.200/32", AddressClass.METADATA),
          v4("168.63.129.16/32", AddressClass.METADATA),
          v4("0.0.0.0/8", AddressClass.NON_ROUTABLE),
          v4("224.0.0.0/3", AddressClass.NON_ROUTABLE),
          v4("192.0.0.0/24", AddressClass.NON_ROUTABLE),
          v4("192.0.2.0/24", AddressClass.NON_ROUTABLE),
          v4("192.88.99.0/24", AddressClass.NON_ROUTABLE),
          v4("198.18.0.0/15", AddressClass.NON_ROUTABLE),
          v4("198.51.100.0/24", AddressClass.NON_ROUTABLE),
          v4("203.0.113.0/24", AddressClass.NON_ROUTABLE),
          v4("10.0.0.0/8", AddressClass.PRIVATE),
          v4("127.0.0.0/8", AddressClass.PRIVATE),
          v4("172.16.0.0/12", AddressClass.PRIVATE),
          v4("192.168.0.0/16", AddressClass.PRIVATE),
          v4("100.64.0.0/10", AddressClass.PRIVATE));

  /** IPv6 special-purpose space; embedded IPv4 forms are handled before this table. */
  private static final List<Prefix> V6 =
      List.of(
          v6("::1/128", AddressClass.PRIVATE),
          v6("::/96", AddressClass.NON_ROUTABLE),
          v6("fd00:ec2::254/128", AddressClass.METADATA),
          v6("fe80::/10", AddressClass.METADATA),
          v6("ff00::/8", AddressClass.NON_ROUTABLE),
          v6("2002::/16", AddressClass.NON_ROUTABLE),
          v6("2001::/32", AddressClass.NON_ROUTABLE),
          v6("2001:db8::/32", AddressClass.NON_ROUTABLE),
          v6("64:ff9b::/32", AddressClass.NON_ROUTABLE),
          v6("100::/64", AddressClass.NON_ROUTABLE),
          v6("fec0::/10", AddressClass.NON_ROUTABLE),
          v6("fc00::/7", AddressClass.PRIVATE));

  private static final Prefix MAPPED = v6("::ffff:0:0/96", AddressClass.PUBLIC);
  private static final Prefix NAT64 = v6("64:ff9b::/96", AddressClass.PUBLIC);
  private static final Prefix GLOBAL_UNICAST = v6("2000::/3", AddressClass.PUBLIC);

  private static AddressClass expectedV4(BigInteger address) {
    for (Prefix p : V4) {
      if (p.contains(address)) {
        return p.kind();
      }
    }
    return AddressClass.PUBLIC;
  }

  private static AddressClass expectedV6(BigInteger address) {
    BigInteger low32 = address.and(BigInteger.ONE.shiftLeft(32).subtract(BigInteger.ONE));
    if (MAPPED.contains(address) || NAT64.contains(address)) {
      return expectedV4(low32);
    }
    for (Prefix p : V6) {
      if (p.contains(address)) {
        return p.kind();
      }
    }
    return GLOBAL_UNICAST.contains(address) ? AddressClass.PUBLIC : AddressClass.NON_ROUTABLE;
  }

  private static byte[] bytes(BigInteger value, int length) {
    byte[] raw = value.toByteArray();
    byte[] out = new byte[length];
    int copy = Math.min(raw.length, length);
    System.arraycopy(raw, raw.length - copy, out, length - copy, copy);
    return out;
  }

  private static AddressClass classify(BigInteger value, int length) {
    try {
      return AddressClassifier.classify(InetAddress.getByAddress(bytes(value, length)));
    } catch (UnknownHostException e) {
      throw new AssertionError(e);
    }
  }

  @Test
  void everyIpv4SixteenAndItsDisguisesAreClassifiedByTheirBytes() {
    int[] thirds = {0, 1, 2, 63, 99, 100, 113, 128, 129, 255};
    int[] fourths = {0, 1, 16, 200, 254, 255};
    BigInteger mappedPrefix = value("::ffff:0:0");
    BigInteger nat64Prefix = value("64:ff9b::");
    List<String> mismatches = new ArrayList<>();
    int checked = 0;
    for (int a = 0; a < 256; a++) {
      for (int b = 0; b < 256; b++) {
        for (int c : thirds) {
          for (int d : fourths) {
            BigInteger v = BigInteger.valueOf(((long) a << 24) | (b << 16) | (c << 8) | d);
            AddressClass expected = expectedV4(v);
            AddressClass plain = classify(v, 4);
            AddressClass mapped = classify(mappedPrefix.or(v), 16);
            AddressClass nat64 = classify(nat64Prefix.or(v), 16);
            checked++;
            if (plain != expected || mapped != expected || nat64 != expected) {
              if (mismatches.size() < 20) {
                mismatches.add(
                    a
                        + "."
                        + b
                        + "."
                        + c
                        + "."
                        + d
                        + " expected "
                        + expected
                        + " but "
                        + plain
                        + "/"
                        + mapped
                        + "/"
                        + nat64);
              }
            }
          }
        }
      }
    }
    assertThat(mismatches).isEmpty();
    assertThat(checked).isEqualTo(65_536 * thirds.length * fourths.length);
  }

  @Provide
  Arbitrary<BigInteger> ipv6() {
    List<Prefix> all = new ArrayList<>(V6);
    all.add(MAPPED);
    all.add(NAT64);
    all.add(GLOBAL_UNICAST);
    Arbitrary<BigInteger> random =
        Arbitraries.bigIntegers()
            .between(BigInteger.ZERO, BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE));
    Arbitrary<BigInteger> inside =
        Arbitraries.of(all)
            .flatMap(
                p ->
                    random.map(
                        r -> {
                          BigInteger hostMask =
                              BigInteger.ONE.shiftLeft(128 - p.length()).subtract(BigInteger.ONE);
                          return p.network().andNot(hostMask).or(r.and(hostMask));
                        }));
    Arbitrary<BigInteger> edges =
        Arbitraries.of(all)
            .flatMap(
                p -> {
                  BigInteger hostMask =
                      BigInteger.ONE.shiftLeft(128 - p.length()).subtract(BigInteger.ONE);
                  BigInteger first = p.network().andNot(hostMask);
                  BigInteger last = first.or(hostMask);
                  BigInteger max = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);
                  return Arbitraries.of(
                      first,
                      last,
                      first.signum() == 0 ? first : first.subtract(BigInteger.ONE),
                      last.equals(max) ? last : last.add(BigInteger.ONE));
                });
    return Arbitraries.oneOf(random, inside, inside, edges);
  }

  @Property(tries = 20_000, seed = "20260925801")
  void everyIpv6AddressIsClassifiedByItsSpecialPurposePrefix(@ForAll("ipv6") BigInteger address) {
    assertThat(classify(address, 16)).as(address.toString(16)).isEqualTo(expectedV6(address));
  }

  @Test
  void baseUrlsAreOnlyPlainSchemeHostAndPort() {
    Map<String, Boolean> table =
        Map.ofEntries(
            Map.entry("https://payments.fixture.internal", true),
            Map.entry("https://payments.fixture.internal:8443", true),
            Map.entry("https://payments.fixture.internal/", true),
            Map.entry("HTTPS://Payments.Fixture.Internal", true),
            Map.entry("https://[fd00::5]:8443", true),
            Map.entry("https://user@payments.fixture.internal", false),
            Map.entry("https://user:pw@payments.fixture.internal", false),
            Map.entry("https://payments.fixture.internal/v1", false),
            Map.entry("https://payments.fixture.internal?x=1", false),
            Map.entry("https://payments.fixture.internal#frag", false),
            Map.entry("ftp://payments.fixture.internal", false),
            Map.entry("file:///etc/passwd", false),
            Map.entry("http://payments.fixture.internal", false),
            Map.entry("https://payments.fixture.internal.", false),
            Map.entry("https://pay_ments.fixture.internal", false),
            Map.entry("https://payments.fixture.internal:0", false),
            Map.entry("https://payments.fixture.internal:65536", false),
            Map.entry("https://-payments.fixture.internal", false),
            Map.entry("https://", false),
            Map.entry("payments.fixture.internal", false));
    for (Map.Entry<String, Boolean> row : table.entrySet()) {
      Throwable thrown =
          catchThrowable(
              () ->
                  ApprovedDestination.fromBaseUrl(
                      new DestinationId("dest-b1"), row.getKey(), List.of(), List.of()));
      if (row.getValue()) {
        assertThat(thrown).as(row.getKey()).isNull();
      } else {
        assertThat(thrown).as(row.getKey()).isInstanceOf(IllegalArgumentException.class);
      }
    }
    // Plain http only for a registered private service.
    assertThat(
            catchThrowable(
                () ->
                    ApprovedDestination.fromBaseUrl(
                        new DestinationId("dest-b1"),
                        "http://10.20.0.5:8080",
                        List.of(Cidr.parse("10.20.0.0/16")),
                        List.of())))
        .isNull();
  }
}
