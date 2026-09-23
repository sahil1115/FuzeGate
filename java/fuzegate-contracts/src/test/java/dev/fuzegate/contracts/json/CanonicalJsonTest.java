package dev.fuzegate.contracts.json;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** AT-CANON-05: RFC 8785 canonical bytes and domain-separated digests. */
@Tag("AT-CANON-05")
class CanonicalJsonTest {

  private static String cp(int codePoint) {
    return new String(Character.toChars(codePoint));
  }

  @Test
  void sortsMembersByUtf16CodeUnitsAsRfc8785Requires() {
    // RFC 8785 section 3.2.3: U+1F600 (surrogates D83D DE00) sorts BEFORE U+FB33 in UTF-16 order,
    // although it is the larger code point; plain code-point sorting would get this wrong.
    Map<String, JsonValue> members = new LinkedHashMap<>();
    members.put(cp(0x20AC), new JsonString("Euro Sign"));
    members.put("\r", new JsonString("Carriage Return"));
    members.put(cp(0xFB33), new JsonString("Hebrew Letter Dalet With Dagesh"));
    members.put("1", new JsonString("One"));
    members.put(cp(0x1F600), new JsonString("Emoji: Grinning Face"));
    members.put(cp(0x0080), new JsonString("Control"));
    members.put(cp(0x00F6), new JsonString("Latin Small Letter O With Diaeresis"));
    String canonical = CanonicalJson.string(new JsonObject(members));
    List<String> order =
        List.of("\\r", "1", cp(0x0080), cp(0x00F6), cp(0x20AC), cp(0x1F600), cp(0xFB33));
    int last = -1;
    for (String key : order) {
      int index = canonical.indexOf("\"" + key + "\"");
      assertThat(index).as(key).isGreaterThan(last);
      last = index;
    }
  }

  @Test
  void escapesOnlyWhatRfc8785Requires() {
    String input = cp(0x20AC) + "$" + cp(0x0F) + "\nA'B\"\\/" + cp(0x7F) + cp(0x2028);
    String expected = "\"" + cp(0x20AC) + "$\\u000f\\nA'B\\\"\\\\/" + cp(0x7F) + cp(0x2028) + "\"";
    assertThat(CanonicalJson.string(new JsonString(input))).isEqualTo(expected);
  }

  @Test
  void noWhitespaceAndPlainIntegers() {
    Map<String, JsonValue> members = new LinkedHashMap<>();
    members.put(
        "b", new JsonArray(List.of(new JsonInteger(-1), JsonBoolean.FALSE, JsonNull.INSTANCE)));
    members.put("a", new JsonInteger(9_007_199_254_740_991L));
    assertThat(CanonicalJson.string(new JsonObject(members)))
        .isEqualTo("{\"a\":9007199254740991,\"b\":[-1,false,null]}");
  }

  @Test
  void equivalentDocumentsHaveIdenticalBytes() {
    ParseLimits limits = ParseLimits.UNTRUSTED_INPUT;
    byte[] a = "{\"x\":1,\"y\":{\"k\":\"A\"}}".getBytes(StandardCharsets.UTF_8);
    byte[] b =
        ("{ \"y\" : { \"k\" : \"" + StrictJsonParserTest.esc("0041") + "\" } ,\n \"x\" : 1 }")
            .getBytes(StandardCharsets.UTF_8);
    assertThat(CanonicalJson.bytes(StrictJsonParser.parseObject(a, limits)))
        .isEqualTo(CanonicalJson.bytes(StrictJsonParser.parseObject(b, limits)));
  }

  @Test
  void neverNormalizesDistinctStrings() {
    // NFC-equivalent but byte-distinct strings stay distinct (FuzeGate rejects, never normalizes).
    String composed = cp(0x00E9);
    String decomposed = "e" + cp(0x0301);
    assertThat(CanonicalJson.string(new JsonString(composed)))
        .isNotEqualTo(CanonicalJson.string(new JsonString(decomposed)));
    assertThat(CanonicalJson.string(new JsonString("Order-1")))
        .isNotEqualTo(CanonicalJson.string(new JsonString("order-1")));
  }

  @Test
  void digestsAreDomainSeparated() {
    JsonObject value = JsonObject.builder().put("a", 1).build();
    assertThat(Digests.of(DigestDomain.ACTION, value))
        .isNotEqualTo(Digests.of(DigestDomain.APPROVAL_ENVELOPE, value));
    assertThat(Digests.of(DigestDomain.ACTION, value).value()).matches("sha256:[0-9a-f]{64}");
  }
}
