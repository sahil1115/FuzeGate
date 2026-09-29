package dev.fuzegate.adapters.support;

import dev.fuzegate.contracts.schema.TextRules;
import java.text.Normalizer;

/**
 * Sanitizes untrusted protected-system text before it leaves the executor: removes control, bidi
 * and zero-width characters (the {@link TextRules} forbidden set), normalizes to NFC and bounds the
 * length by code points. The result always satisfies {@link TextRules#check}. Sanitizing does not
 * make content trustworthy; results stay labelled untrusted.
 */
final class Sanitizer {

  private Sanitizer() {}

  static String text(String raw, int maxCodePoints) {
    StringBuilder kept = new StringBuilder(Math.min(raw.length(), maxCodePoints * 2));
    for (int i = 0; i < raw.length(); ) {
      int cp = raw.codePointAt(i);
      i += Character.charCount(cp);
      if (!TextRules.forbidden(cp) && !Character.isSurrogate((char) cp)) {
        kept.appendCodePoint(cp);
      }
    }
    String normalized = Normalizer.normalize(kept, Normalizer.Form.NFC);
    if (normalized.codePointCount(0, normalized.length()) <= maxCodePoints) {
      return normalized;
    }
    String cut = normalized.substring(0, normalized.offsetByCodePoints(0, maxCodePoints));
    return Normalizer.normalize(cut, Normalizer.Form.NFC);
  }
}
