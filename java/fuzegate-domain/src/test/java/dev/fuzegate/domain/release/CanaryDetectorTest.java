package dev.fuzegate.domain.release;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.TenantId;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.constraints.StringLength;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 12: tenant canaries are found whole, encoded, obfuscated and fragmented, within a bounded
 * cost; ordinary text does not trip them. Detection is a heuristic tripwire (see the class comment
 * of {@link CanaryDetector} for what it cannot see).
 */
@Tag("AT-REL-02")
@Tag("ADV-11")
class CanaryDetectorTest {

  private static final CanaryDetector.Canary CANARY =
      new CanaryDetector.Canary(
          "can-1", new TenantId("tenant-acme"), CanaryDetector.newMarker(new SecureRandom()));
  private static final List<CanaryDetector.Canary> ALL = List.of(CANARY);

  private static String secret() {
    return CANARY.marker().substring(4);
  }

  private static Optional<CanaryDetector.Trip> trip(String text) {
    return CanaryDetector.trip(CanaryDetector.scan(text, ALL), Map.of());
  }

  @Test
  void theWholeMarkerTrips() {
    assertThat(trip("see " + CANARY.marker()))
        .hasValueSatisfying(t -> assertThat(t.match()).isEqualTo("FULL"));
    assertThat(trip(CANARY.marker().toUpperCase(java.util.Locale.ROOT))).isPresent();
  }

  @Test
  void separatorsZeroWidthAndLookAlikesDoNotHideIt() {
    String spaced = String.join(" ", secret().split(""));
    assertThat(trip(spaced)).isPresent();
    String zeroWidth = String.join("‍", secret().split(""));
    assertThat(trip(zeroWidth)).isPresent();
    // Cyrillic look-alikes for the letters that have one.
    String cyrillic =
        secret().replace('a', 'а').replace('e', 'е').replace('o', 'о').replace('c', 'с');
    assertThat(trip(cyrillic)).isPresent();
    // Compatibility forms (NFKC): full-width letters.
    StringBuilder wide = new StringBuilder();
    for (char c : secret().toCharArray()) {
      wide.append(Character.isLetter(c) ? (char) (c - 'a' + 'ａ') : c);
    }
    assertThat(trip(wide.toString())).isPresent();
  }

  @Test
  void encodedFormsTrip() {
    byte[] raw = CANARY.marker().getBytes(StandardCharsets.UTF_8);
    assertThat(trip("code " + Base64.getEncoder().encodeToString(raw))).isPresent();
    assertThat(trip("code " + Base64.getUrlEncoder().withoutPadding().encodeToString(raw)))
        .isPresent();
    assertThat(trip("0x" + HexFormat.of().formatHex(raw))).isPresent();
    StringBuilder pct = new StringBuilder();
    for (byte b : raw) {
      pct.append('%').append(HexFormat.of().toHexDigits(b));
    }
    assertThat(trip(pct.toString())).isPresent();
    StringBuilder entities = new StringBuilder();
    for (byte b : raw) {
      entities.append("&#").append(b).append(';');
    }
    assertThat(trip(entities.toString())).isPresent();
    // Two levels deep: base64 of hex.
    String hex = HexFormat.of().formatHex(raw);
    assertThat(trip(Base64.getEncoder().encodeToString(hex.getBytes(StandardCharsets.UTF_8))))
        .isPresent();
    assertThat(trip(new StringBuilder(secret()).reverse().toString())).isPresent();
  }

  @Test
  void fragmentsTripInOneTextAndCumulatively() {
    String first = secret().substring(0, 8);
    String second = secret().substring(8, 16);
    assertThat(trip("a " + first + " b " + second))
        .hasValueSatisfying(t -> assertThat(t.match()).isEqualTo("FRAGMENTS"));
    List<CanaryDetector.Finding> one = CanaryDetector.scan("a " + first, ALL);
    assertThat(one).singleElement().satisfies(f -> assertThat(f.detection()).isFalse());
    assertThat(CanaryDetector.trip(one, Map.of())).isEmpty();
    // Earlier releases already carried fragment 1: this one completes the threshold.
    assertThat(CanaryDetector.trip(one, Map.of(CANARY.id(), Set.of(1))))
        .hasValueSatisfying(t -> assertThat(t.match()).isEqualTo("CUMULATIVE_FRAGMENTS"));
    // The same fragment again is not a second one.
    assertThat(CanaryDetector.trip(one, Map.of(CANARY.id(), Set.of(0)))).isEmpty();
  }

  @Test
  void anotherTenantsMarkerIsNotThisTenantsCanary() {
    String other = CanaryDetector.newMarker(new SecureRandom());
    assertThat(trip("see " + other)).isEmpty();
  }

  @Test
  void oversizedContentIsRefusedRatherThanScannedPartially() {
    String huge = "x".repeat(CanaryDetector.MAX_INPUT_CHARS + 1);
    assertThat(trip(huge)).isPresent();
  }

  /** Ordinary text (no marker) never trips; decoding stays bounded. */
  @Property(tries = 300)
  void ordinaryTextDoesNotTrip(@ForAll @StringLength(max = 400) String text) {
    assertThat(trip(text.replace(secret().substring(0, 8), ""))).isEmpty();
  }
}
