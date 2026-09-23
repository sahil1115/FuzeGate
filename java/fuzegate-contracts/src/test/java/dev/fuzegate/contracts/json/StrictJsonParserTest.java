package dev.fuzegate.contracts.json;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import java.nio.charset.StandardCharsets;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * AT-CANON-01..04, ADV-09: the tokenizer rejects duplicates, non-JSON numbers, malformed Unicode
 * and resource abuse before any schema binding.
 */
@Tag("AT-CANON-01")
@Tag("AT-CANON-03")
@Tag("AT-CANON-04")
@Tag("ADV-09")
class StrictJsonParserTest {

  private static final ParseLimits LIMITS = new ParseLimits(4096, 4, 64, 8);

  /** A JSON escape sequence built at runtime (backslash, 'u', four hex digits). */
  static String esc(String hex) {
    return "\\" + "u" + hex;
  }

  private static JsonObject parse(String json) {
    return StrictJsonParser.parseObject(json.getBytes(StandardCharsets.UTF_8), LIMITS);
  }

  private static ViolationCode codeOf(byte[] bytes) {
    try {
      StrictJsonParser.parseObject(bytes, LIMITS);
    } catch (ContractViolation v) {
      return v.code();
    }
    throw new AssertionError("expected rejection");
  }

  static Stream<Arguments> rejected() {
    return Stream.of(
        Arguments.of("{\"a\":1,\"a\":2}", ViolationCode.DUPLICATE_KEY),
        Arguments.of("{\"a\":1,\"" + esc("0061") + "\":2}", ViolationCode.DUPLICATE_KEY),
        Arguments.of("{\"o\":{\"x\":1,\"x\":1}}", ViolationCode.DUPLICATE_KEY),
        Arguments.of("{\"a\":NaN}", ViolationCode.MALFORMED_JSON),
        Arguments.of("{\"a\":Infinity}", ViolationCode.MALFORMED_JSON),
        Arguments.of("{\"a\":-Infinity}", ViolationCode.MALFORMED_JSON),
        Arguments.of("{\"a\":1.5}", ViolationCode.NON_INTEGER_NUMBER),
        Arguments.of("{\"a\":1.0}", ViolationCode.NON_INTEGER_NUMBER),
        Arguments.of("{\"a\":1e3}", ViolationCode.NON_INTEGER_NUMBER),
        Arguments.of("{\"a\":9007199254740992}", ViolationCode.NUMBER_OUT_OF_RANGE),
        Arguments.of("{\"a\":-9007199254740992}", ViolationCode.NUMBER_OUT_OF_RANGE),
        Arguments.of("{\"a\":123456789012345678901234567890}", ViolationCode.NUMBER_OUT_OF_RANGE),
        Arguments.of("{\"a\":01}", ViolationCode.MALFORMED_JSON),
        Arguments.of("{\"a\":'x'}", ViolationCode.MALFORMED_JSON),
        Arguments.of("{/*c*/\"a\":1}", ViolationCode.MALFORMED_JSON),
        Arguments.of("{\"a\":1,}", ViolationCode.MALFORMED_JSON),
        Arguments.of("{\"a\":\"" + esc("d800") + "\"}", ViolationCode.INVALID_UNICODE),
        Arguments.of(
            "{\"a\":\"" + esc("dc00") + esc("d800") + "\"}", ViolationCode.INVALID_UNICODE),
        Arguments.of("{\"a\":\"" + esc("fffe") + "\"}", ViolationCode.INVALID_UNICODE),
        Arguments.of("{\"a\":\"" + esc("fdd0") + "\"}", ViolationCode.INVALID_UNICODE),
        Arguments.of(
            "{\"a\":\"" + esc("dbff") + esc("dfff") + "\"}", ViolationCode.INVALID_UNICODE),
        Arguments.of("{\"a\":1} {}", ViolationCode.TRAILING_CONTENT),
        Arguments.of("[1]", ViolationCode.ROOT_NOT_OBJECT),
        Arguments.of("\"x\"", ViolationCode.ROOT_NOT_OBJECT),
        Arguments.of("{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":1}}}}}", ViolationCode.NESTING_TOO_DEEP),
        Arguments.of("{\"a\":[[[[1]]]]}", ViolationCode.NESTING_TOO_DEEP),
        Arguments.of("{\"a\":\"" + "x".repeat(65) + "\"}", ViolationCode.STRING_TOO_LONG),
        Arguments.of("{\"" + "k".repeat(65) + "\":1}", ViolationCode.STRING_TOO_LONG),
        Arguments.of("{\"a\":[1,2,3,4,5,6,7,8,9]}", ViolationCode.COLLECTION_TOO_LARGE),
        Arguments.of(
            "{\"a\":1,\"b\":1,\"c\":1,\"d\":1,\"e\":1,\"f\":1,\"g\":1,\"h\":1,\"i\":1}",
            ViolationCode.COLLECTION_TOO_LARGE),
        Arguments.of("{\"a\":", ViolationCode.MALFORMED_JSON),
        Arguments.of("", ViolationCode.ROOT_NOT_OBJECT));
  }

  @ParameterizedTest
  @MethodSource("rejected")
  void rejectsWithStableCode(String json, ViolationCode expected) {
    assertThat(codeOf(json.getBytes(StandardCharsets.UTF_8))).isEqualTo(expected);
  }

  @Test
  void acceptsExactlyTheDepthLimit() {
    assertThat(parse("{\"a\":{\"b\":{\"c\":{\"d\":1}}}}").get("a")).isPresent();
  }

  @Test
  void rejectsMalformedUtf8AndBom() {
    byte[] prefix = "{\"a\":\"".getBytes(StandardCharsets.UTF_8);
    byte[] suffix = "\"}".getBytes(StandardCharsets.UTF_8);
    for (byte[] bad :
        new byte[][] {
          {(byte) 0xC3, 0x28},
          {(byte) 0xC0, (byte) 0xAF},
          {(byte) 0xED, (byte) 0xA0, (byte) 0x80},
          {(byte) 0xF4, (byte) 0x90, (byte) 0x80, (byte) 0x80},
          {(byte) 0xE2, (byte) 0x82}
        }) {
      byte[] doc = new byte[prefix.length + bad.length + suffix.length];
      System.arraycopy(prefix, 0, doc, 0, prefix.length);
      System.arraycopy(bad, 0, doc, prefix.length, bad.length);
      System.arraycopy(suffix, 0, doc, prefix.length + bad.length, suffix.length);
      assertThat(codeOf(doc)).isEqualTo(ViolationCode.INVALID_ENCODING);
    }
    byte[] bom = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, '{', '}'};
    assertThat(codeOf(bom)).isEqualTo(ViolationCode.INVALID_ENCODING);
  }

  @Test
  void rejectsOversizedDocumentsBeforeTokenizing() {
    byte[] huge = ("{\"a\":\"" + "x".repeat(5000) + "\"}").getBytes(StandardCharsets.UTF_8);
    assertThat(codeOf(huge)).isEqualTo(ViolationCode.DOCUMENT_TOO_LARGE);
  }

  @Test
  void acceptsBoundaryValuesAndDecodesEscapes() {
    JsonObject parsed =
        parse(
            "{\"max\":9007199254740991,\"min\":-9007199254740991,\"zero\":-0,\"s\":\"A"
                + esc("0042")
                + "\",\"e\":"
                + "\""
                + esc("d83d")
                + esc("de00")
                + "\",\"n\":null,\"t\":true}");
    assertThat(parsed.get("max")).contains(new JsonInteger(9_007_199_254_740_991L));
    assertThat(parsed.get("min")).contains(new JsonInteger(-9_007_199_254_740_991L));
    assertThat(parsed.get("zero")).contains(new JsonInteger(0));
    assertThat(parsed.get("s")).contains(new JsonString("AB"));
    assertThat(parsed.get("e")).contains(new JsonString(new String(Character.toChars(0x1F600))));
    assertThat(parsed.get("n")).contains(JsonNull.INSTANCE);
    assertThat(parsed.get("t")).contains(JsonBoolean.TRUE);
  }

  @Test
  void violationsNeverEchoInputValues() {
    String secret = "SECRET-VALUE-" + "z".repeat(60);
    assertThatThrownBy(() -> parse("{\"a\":\"" + secret + "\"}"))
        .isInstanceOf(ContractViolation.class)
        .satisfies(e -> assertThat(e.getMessage()).doesNotContain("SECRET-VALUE"));
  }
}
