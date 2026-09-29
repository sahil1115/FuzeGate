package dev.fuzegate.contracts.schema;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import java.text.Normalizer;

/**
 * Rules for human-readable text members (objectives, rationale, template slot values).
 *
 * <p>FuzeGate never rewrites text: input that is not already NFC is rejected rather than
 * normalized, so the stored bytes and digests always equal what was submitted. Forbidden: C0
 * controls except LF and TAB; DEL and C1 controls; bidirectional embedding/override/isolate marks
 * (U+202A-202E, U+2066-2069, U+200E, U+200F, U+061C); zero-width space U+200B; byte order mark
 * U+FEFF; line/paragraph separators U+2028/2029.
 */
public final class TextRules {

  private TextRules() {}

  public static void check(String value, String path) {
    for (int i = 0; i < value.length(); ) {
      int cp = value.codePointAt(i);
      if (forbidden(cp)) {
        throw new ContractViolation(
            ViolationCode.FORBIDDEN_CHARACTER, path, "text contains a forbidden character");
      }
      i += Character.charCount(cp);
    }
    if (!Normalizer.isNormalized(value, Normalizer.Form.NFC)) {
      throw new ContractViolation(ViolationCode.TEXT_NOT_NFC, path, "text is not in NFC");
    }
  }

  /**
   * Whether a code point is forbidden in FuzeGate text (also used to sanitize untrusted output).
   */
  public static boolean forbidden(int cp) {
    if (cp < 0x20) {
      return cp != 0x0A && cp != 0x09;
    }
    return (cp >= 0x7F && cp <= 0x9F)
        || (cp >= 0x202A && cp <= 0x202E)
        || (cp >= 0x2066 && cp <= 0x2069)
        || cp == 0x200E
        || cp == 0x200F
        || cp == 0x061C
        || cp == 0x200B
        || cp == 0xFEFF
        || cp == 0x2028
        || cp == 0x2029;
  }
}
