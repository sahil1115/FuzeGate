package dev.fuzegate.adapters.transport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.model.DestinationId;
import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Address classification by raw bytes (AT-NET-02, ADV-03): alternative spellings of private and
 * metadata addresses (IPv4-mapped IPv6, NAT64, 6to4) are recognized, metadata is never allowed, and
 * only explicitly registered private ranges are.
 */
@Tag("AT-NET-02")
@Tag("ADV-03")
class AddressClassifierTest {

  private static InetAddress ip(String literal) {
    return InetAddress.ofLiteral(literal);
  }

  @Test
  void classifiesByBytesIncludingDisguisedForms() {
    Map<String, AddressClass> expected =
        Map.ofEntries(
            Map.entry("8.8.8.8", AddressClass.PUBLIC),
            Map.entry("2606:4700::1111", AddressClass.PUBLIC),
            Map.entry("10.1.2.3", AddressClass.PRIVATE),
            Map.entry("172.16.0.1", AddressClass.PRIVATE),
            Map.entry("172.31.255.255", AddressClass.PRIVATE),
            Map.entry("172.32.0.1", AddressClass.PUBLIC),
            Map.entry("192.168.1.1", AddressClass.PRIVATE),
            Map.entry("127.0.0.1", AddressClass.PRIVATE),
            Map.entry("100.64.0.1", AddressClass.PRIVATE),
            Map.entry("::1", AddressClass.PRIVATE),
            Map.entry("fd12:3456::1", AddressClass.PRIVATE),
            Map.entry("169.254.169.254", AddressClass.METADATA),
            Map.entry("169.254.170.2", AddressClass.METADATA),
            Map.entry("100.100.100.200", AddressClass.METADATA),
            Map.entry("168.63.129.16", AddressClass.METADATA),
            Map.entry("fd00:ec2::254", AddressClass.METADATA),
            Map.entry("fe80::1", AddressClass.METADATA),
            Map.entry("::ffff:169.254.169.254", AddressClass.METADATA),
            Map.entry("::ffff:10.0.0.1", AddressClass.PRIVATE),
            Map.entry("64:ff9b::a9fe:a9fe", AddressClass.METADATA),
            Map.entry("64:ff9b::a00:1", AddressClass.PRIVATE),
            Map.entry("0.0.0.0", AddressClass.NON_ROUTABLE),
            Map.entry("::", AddressClass.NON_ROUTABLE),
            Map.entry("::a9fe:a9fe", AddressClass.NON_ROUTABLE),
            Map.entry("255.255.255.255", AddressClass.NON_ROUTABLE),
            Map.entry("224.0.0.1", AddressClass.NON_ROUTABLE),
            Map.entry("ff02::1", AddressClass.NON_ROUTABLE),
            Map.entry("192.0.2.10", AddressClass.NON_ROUTABLE),
            Map.entry("198.18.0.1", AddressClass.NON_ROUTABLE),
            Map.entry("2002:a9fe:a9fe::1", AddressClass.NON_ROUTABLE),
            Map.entry("2001:0:4136:e378::1", AddressClass.NON_ROUTABLE),
            Map.entry("2001:db8::1", AddressClass.NON_ROUTABLE),
            Map.entry("fec0::1", AddressClass.NON_ROUTABLE));
    expected.forEach(
        (literal, addressClass) ->
            assertThat(AddressClassifier.classify(ip(literal)))
                .as(literal)
                .isEqualTo(addressClass));
  }

  @Test
  void onlyStrictLiteralsAreLiterals() {
    for (String notLiteral :
        new String[] {"2130706433", "0x7f.0.0.1", "0177.0.0.1", "127.1", "127.0.0.01", "a.b"}) {
      assertThat(AddressClassifier.literal(notLiteral)).as(notLiteral).isEmpty();
    }
    assertThat(AddressClassifier.literal("127.0.0.1")).isPresent();
    assertThat(AddressClassifier.literal("::1")).isPresent();
  }

  @Test
  void registeredRangesMustBeNarrowPrivateAndExact() {
    assertThat(Cidr.parse("10.96.100.12/32").contains(ip("10.96.100.12"))).isTrue();
    assertThat(Cidr.parse("10.96.100.12/32").contains(ip("10.96.100.13"))).isFalse();
    assertThat(Cidr.parse("10.96.0.0/16").contains(ip("10.96.200.1"))).isTrue();
    assertThat(Cidr.parse("fd00:1::/64").contains(ip("fd00:1::5"))).isTrue();
    assertThat(Cidr.parse("10.96.0.0/16").contains(ip("::ffff:10.96.0.1"))).isTrue();
    for (String bad :
        new String[] {
          "169.254.0.0/16", // metadata
          "8.8.8.0/24", // public
          "0.0.0.0/0", // everything
          "10.0.0.0/7", // wider than /8
          "10.96.100.12/16", // host bits set
          "fd00::/32", // wider than /48
          "provider.local/32", // not a literal
          "10.0.0.1"
        }) {
      assertThatThrownBy(() -> Cidr.parse(bad))
          .as(bad)
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Test
  void resolverAllowsOnlyWhatTheDestinationRegistered() {
    ApprovedDestination publicDestination =
        new ApprovedDestination(
            new DestinationId("dest-public"),
            "https",
            "api.example.test",
            443,
            List.of(),
            List.of());
    ApprovedDestination privateService =
        new ApprovedDestination(
            new DestinationId("dest-private"),
            "http",
            "provider.internal.test",
            8090,
            List.of(Cidr.parse("10.96.100.12/32")),
            List.of());
    assertThat(ValidatingDnsResolver.rejection(publicDestination, ip("8.8.8.8"))).isEmpty();
    assertThat(ValidatingDnsResolver.rejection(publicDestination, ip("10.96.100.12")))
        .contains("PRIVATE_ADDRESS_NOT_REGISTERED");
    assertThat(ValidatingDnsResolver.rejection(privateService, ip("10.96.100.12"))).isEmpty();
    assertThat(ValidatingDnsResolver.rejection(privateService, ip("10.96.100.13")))
        .contains("PRIVATE_ADDRESS_NOT_REGISTERED");
    assertThat(ValidatingDnsResolver.rejection(privateService, ip("8.8.8.8")))
        .contains("PUBLIC_ADDRESS_FOR_PRIVATE_SERVICE");
    assertThat(ValidatingDnsResolver.rejection(privateService, ip("169.254.169.254")))
        .contains("METADATA_ADDRESS");
    assertThat(ValidatingDnsResolver.rejection(publicDestination, ip("0.0.0.0")))
        .contains("NON_ROUTABLE_ADDRESS");
  }

  @Test
  void plaintextIsOnlyForRegisteredPrivateServices() {
    assertThatThrownBy(
            () ->
                new ApprovedDestination(
                    new DestinationId("dest-x"),
                    "http",
                    "api.example.test",
                    80,
                    List.of(),
                    List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () ->
                new ApprovedDestination(
                    new DestinationId("dest-x"),
                    "https",
                    "API.example.test",
                    443,
                    List.of(),
                    List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(
            ApprovedDestination.fromBaseUrl(
                    new DestinationId("dest-x"), "https://API.Example.test", List.of(), List.of())
                .host())
        .isEqualTo("api.example.test");
  }
}
