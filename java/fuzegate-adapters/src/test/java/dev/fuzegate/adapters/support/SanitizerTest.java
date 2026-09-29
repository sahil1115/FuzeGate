package dev.fuzegate.adapters.support;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.schema.TextRules;
import org.junit.jupiter.api.Test;

class SanitizerTest {

  private static String withCodePoints(String prefix, int... codePoints) {
    StringBuilder b = new StringBuilder(prefix);
    for (int cp : codePoints) {
      b.appendCodePoint(cp);
    }
    return b.toString();
  }

  @Test
  void removesControlBidiAndZeroWidthCharactersButKeepsNewlines() {
    String raw = withCodePoints("a", 0x07, 0x202E, 0x2066, 0x200B, 0xFEFF, 0x0A, 0x09, 0x9F) + "b";
    String clean = Sanitizer.text(raw, 100);
    assertThat(clean).isEqualTo("a\n\tb");
    TextRules.check(clean, "/x");
  }

  @Test
  void normalizesToNfcAndBoundsByCodePoints() {
    String decomposed = withCodePoints("e", 0x0301);
    assertThat(Sanitizer.text(decomposed, 10)).isEqualTo(withCodePoints("", 0x00E9));
    String astral = withCodePoints("", 0x1F600, 0x1F600, 0x1F600);
    assertThat(Sanitizer.text(astral, 2).codePointCount(0, Sanitizer.text(astral, 2).length()))
        .isEqualTo(2);
  }
}
