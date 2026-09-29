package dev.fuzegate.contracts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Random;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint A1 parser properties (AT-CANON-01, -03, -04, -06): duplicate keys are rejected at any
 * depth and under any escape spelling; lone surrogates, non-integer numbers and values beyond the
 * I-JSON range are rejected; the nesting limit is exact.
 */
@Tag("AT-CANON-01")
@Tag("AT-CANON-03")
@Tag("AT-CANON-04")
@Tag("AT-CANON-06")
class ParserAdversarialPropertiesTest {

  private static final ParseLimits LIMITS = new ParseLimits(1_000_000, 16, 10_000, 1_000);
  private static final String BS = "\\";

  private static ViolationCode code(String json, ParseLimits limits) {
    try {
      StrictJsonParser.parseObject(json.getBytes(StandardCharsets.UTF_8), limits);
      return null;
    } catch (ContractViolation v) {
      return v.code();
    }
  }

  @Provide
  Arbitrary<String> names() {
    return Arbitraries.strings().withCharRange('a', 'z').ofMinLength(1).ofMaxLength(12);
  }

  /** Escapes every character of {@code name} as a JSON unicode escape (decodes to the same key). */
  private static String escaped(String name) {
    StringBuilder b = new StringBuilder();
    for (int i = 0; i < name.length(); i++) {
      b.append(BS).append('u').append(String.format("%04x", (int) name.charAt(i)));
    }
    return b.toString();
  }

  @Property(tries = 500)
  void duplicateKeysAreRejectedAtAnyDepthAndSpelling(
      @ForAll("names") String key,
      @ForAll @IntRange(min = 0, max = 10) int depth,
      @ForAll boolean escapeSecond) {
    String inner =
        "{\"" + key + "\":1,\"other\":2,\"" + (escapeSecond ? escaped(key) : key) + "\":3}";
    String json = inner;
    for (int i = 0; i < depth; i++) {
      json = "{\"n" + i + "\":" + json + "}";
    }
    assertThat(code(json, LIMITS)).isEqualTo(ViolationCode.DUPLICATE_KEY);

    // Control: the same nesting without the duplicate parses, so the duplicate is the cause.
    String control = "{\"" + key + "\":1,\"other\":2}";
    for (int i = 0; i < depth; i++) {
      control = "{\"n" + i + "\":" + control + "}";
    }
    assertThat(code(control, LIMITS)).isNull();
  }

  @Property(tries = 300)
  void loneSurrogatesAreRejectedWhetherHighOrLow(
      @ForAll @IntRange(min = 0xD800, max = 0xDFFF) int surrogate, @ForAll Random random) {
    String escape = BS + "u" + HexFormat.of().toHexDigits((short) surrogate);
    String tail = random.nextBoolean() ? "x" : "";
    String json = "{\"text\":\"a" + escape + tail + "\"}";
    assertThat(code(json, LIMITS)).isEqualTo(ViolationCode.INVALID_UNICODE);
  }

  @Property(tries = 300)
  void numbersWithFractionsOrExponentsAreNeverAccepted(
      @ForAll @IntRange(min = 0, max = 100_000) int whole,
      @ForAll @IntRange(min = 0, max = 999) int fraction,
      @ForAll @IntRange(min = 0, max = 2) int form) {
    String number =
        switch (form) {
          case 0 -> whole + "." + fraction;
          case 1 -> whole + "e" + (fraction % 10);
          default -> whole + ".0E+" + (fraction % 5);
        };
    assertThat(code("{\"minor_units\":" + number + "}", LIMITS))
        .isEqualTo(ViolationCode.NON_INTEGER_NUMBER);
  }

  @Property(tries = 300)
  void integersBeyondTheIJsonRangeAreRejected(
      @ForAll @IntRange(min = 1, max = 1_000_000) int excess, @ForAll boolean negative) {
    BigInteger limit = BigInteger.valueOf(9_007_199_254_740_991L);
    BigInteger value = limit.add(BigInteger.valueOf(excess));
    String json = "{\"minor_units\":" + (negative ? "-" : "") + value + "}";
    assertThat(code(json, LIMITS)).isEqualTo(ViolationCode.NUMBER_OUT_OF_RANGE);
    assertThat(code("{\"minor_units\":" + limit + "}", LIMITS)).isNull();
  }

  @Property(tries = 50)
  void theNestingLimitIsExact(@ForAll @IntRange(min = 1, max = 12) int limit) {
    ParseLimits limits = new ParseLimits(1_000_000, limit, 10_000, 1_000);
    String atLimit = "{\"v\":0}";
    for (int i = 1; i < limit; i++) {
      atLimit = "{\"v\":" + atLimit + "}";
    }
    assertThat(code(atLimit, limits)).isNull();
    assertThat(code("{\"v\":" + atLimit + "}", limits)).isEqualTo(ViolationCode.NESTING_TOO_DEEP);
  }

  @Property(tries = 100)
  void theByteLimitIsExact(@ForAll @IntRange(min = 16, max = 4096) int limit) {
    ParseLimits limits = new ParseLimits(limit, 8, 1_000_000, 1_000);
    String prefix = "{\"v\":\"";
    String suffix = "\"}";
    String exact = prefix + "a".repeat(limit - prefix.length() - suffix.length()) + suffix;
    assertThat(exact.getBytes(StandardCharsets.UTF_8)).hasSize(limit);
    JsonObject parsed =
        StrictJsonParser.parseObject(exact.getBytes(StandardCharsets.UTF_8), limits);
    assertThat(parsed.members()).containsKey("v");
    String over = prefix + "a".repeat(limit - prefix.length() - suffix.length() + 1) + suffix;
    assertThatThrownBy(
            () -> StrictJsonParser.parseObject(over.getBytes(StandardCharsets.UTF_8), limits))
        .isInstanceOfSatisfying(
            ContractViolation.class,
            v -> assertThat(v.code()).isEqualTo(ViolationCode.DOCUMENT_TOO_LARGE));
  }
}
