package dev.fuzegate.domain.approval;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.schema.TextRules;
import java.text.Normalizer;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C1: the trusted preview is deterministic and injection-safe (AT-APPR-01, AT-TASK-21),
 * agent rationale is inert display text, and typed confirmation is exact (AT-APPR-05).
 *
 * <p>The provider's opaque order version is the one preview field that may carry any printable
 * ASCII ({@code "}, {@code \}, {@code <}, braces ...); identifiers carry their bounded alphabet.
 * Whatever they hold, the canonical preview parses back strictly to the same document, with exactly
 * the expected members and the values verbatim: no field can add, remove or overwrite a member.
 */
@Tag("AT-APPR-01")
@Tag("AT-TASK-21")
class PreviewInjectionPropertiesTest {

  private static final Set<String> MEMBERS =
      Set.of(
          "schema_version",
          "tenant_id",
          "initiating_principal",
          "workload_id",
          "run_id",
          "action_id",
          "action_digest",
          "operation",
          "adapter",
          "task",
          "target",
          "recipient",
          "amount",
          "refund_reason",
          "state_before",
          "state_after",
          "resource_versions",
          "max_effect",
          "reversibility",
          "durable_side_effects",
          "capabilities",
          "data_classes",
          "destination",
          "policy",
          "risk",
          "kill_generation",
          "executor_id",
          "approval",
          "confirmation");

  /** Trusted inputs a preview is built from (identifiers, opaque version, amounts). */
  record Inputs(
      String order,
      String customer,
      String recipient,
      String version,
      long amount,
      long remaining,
      long generation,
      long risk) {}

  private static ApprovalFixture.Refund refund(Inputs in) {
    ApprovalFixture f = new ApprovalFixture();
    f.order = in.order();
    f.customer = in.customer();
    f.recipient = in.recipient();
    f.orderVersion = in.version();
    f.amountMinor = in.amount();
    f.remainingMinor = in.remaining();
    f.generation = in.generation();
    f.riskRevision = in.risk();
    return f.build();
  }

  /** Equal trusted inputs give byte-identical previews and digests, however often built. */
  @Property(tries = 1_000, seed = "20260926201")
  void equalInputsGiveByteIdenticalPreviews(@ForAll("inputs") Inputs in) {
    ApprovalPreview a = refund(in).preview();
    ApprovalPreview b = refund(in).preview();
    assertThat(CanonicalJson.bytes(a.body())).isEqualTo(CanonicalJson.bytes(b.body()));
    assertThat(a.digest()).isEqualTo(b.digest());
    assertThat(ApprovalPreview.fromBody(a.body())).isEqualTo(a);
  }

  /** The canonical preview parses back to itself, with exactly the expected members. */
  @Property(tries = 2_000, seed = "20260926202")
  void hostileValuesCannotAddRemoveOrOverwriteMembers(@ForAll("inputs") Inputs in) {
    ApprovalPreview preview = refund(in).preview();
    byte[] bytes = CanonicalJson.bytes(preview.body());
    JsonObject parsed = StrictJsonParser.parseObject(bytes, ParseLimits.TRUSTED_RECORD);
    assertThat(parsed).isEqualTo(preview.body());
    assertThat(parsed.members().keySet()).isEqualTo(MEMBERS);
    JsonObject target = (JsonObject) parsed.get("target").orElseThrow();
    assertThat(target.get("order_id")).contains(new JsonString(in.order()));
    assertThat(target.get("customer_id")).contains(new JsonString(in.customer()));
    JsonObject version =
        (JsonObject) ((JsonArray) parsed.get("resource_versions").orElseThrow()).items().get(0);
    assertThat(version.get("version")).contains(new JsonString(in.version()));
    assertThat(preview.expected(ConfirmationField.TARGET)).contains(in.order());
  }

  /** Distinct trusted inputs give distinct preview digests (what the approver saw is bound). */
  @Property(tries = 1_000, seed = "20260926203")
  void anyChangedTrustedInputChangesTheDigest(
      @ForAll("inputs") Inputs a, @ForAll("inputs") Inputs b) {
    if (a.equals(b)) {
      return;
    }
    assertThat(refund(a).preview().digest()).isNotEqualTo(refund(b).preview().digest());
  }

  /**
   * Agent rationale is display text only: after sanitizing it holds no forbidden control, bidi,
   * invisible or unassigned code point and no unpaired surrogate, is NFC, is bounded, is stable
   * when sanitized again, and reports truncation exactly.
   */
  @Property(tries = 3_000, seed = "20260926204")
  void rationaleIsSanitizedBoundedAndStable(@ForAll("hostileText") String raw) {
    Optional<UnverifiedText> text = UnverifiedText.of(Optional.of(raw));
    if (raw.isEmpty()) {
      assertThat(text).isEmpty();
      return;
    }
    String out = text.orElseThrow().text();
    out.codePoints()
        .forEach(
            cp -> {
              assertThat(TextRules.forbidden(cp)).as("U+%04X", cp).isFalse();
              assertThat(Character.getType(cp)).as("U+%04X", cp).isNotEqualTo(Character.UNASSIGNED);
              assertThat(Character.getType(cp)).as("U+%04X", cp).isNotEqualTo(Character.SURROGATE);
            });
    assertThat(Normalizer.isNormalized(out, Normalizer.Form.NFC)).isTrue();
    assertThat(out.codePointCount(0, out.length()))
        .isLessThanOrEqualTo(UnverifiedText.MAX_CODE_POINTS);
    String normalized = Normalizer.normalize(raw, Normalizer.Form.NFC);
    assertThat(text.get().truncated())
        .isEqualTo(
            normalized.codePointCount(0, normalized.length()) > UnverifiedText.MAX_CODE_POINTS);
    assertThat(UnverifiedText.of(Optional.of(out)).orElseThrow().text()).isEqualTo(out);
  }

  /** A lone surrogate never survives sanitizing (it could not be encoded as UTF-8). */
  @Test
  void unpairedSurrogatesAreReplaced() {
    for (String raw :
        List.of(
            "a" + units(0xD800) + "b",
            units(0xDC00),
            "x" + units(0xDBFF),
            cp(0x1F600) + units(0xDE00))) {
      String out = UnverifiedText.of(Optional.of(raw)).orElseThrow().text();
      assertThat(out.codePoints().noneMatch(cp -> Character.getType(cp) == Character.SURROGATE))
          .as(raw.codePoints().mapToObj(cp -> String.format("U+%04X", cp)).toList().toString())
          .isTrue();
    }
  }

  /**
   * Typed confirmation accepts exactly the trusted value (surrounding white space aside): case,
   * numeric reformatting, invisible characters, homoglyphs and partial values are refused.
   */
  @Property(tries = 2_000, seed = "20260926205")
  void typedConfirmationIsExact(
      @ForAll("orders") String order, @ForAll @IntRange(min = 1, max = 99_999) int cents) {
    String amount = String.format("%d.%02d USD", cents / 100, cents % 100);
    Map<ConfirmationField, String> expected = new EnumMap<>(ConfirmationField.class);
    expected.put(ConfirmationField.TARGET, order);
    expected.put(ConfirmationField.AMOUNT, amount);
    List<ConfirmationField> required = List.of(ConfirmationField.TARGET, ConfirmationField.AMOUNT);
    assertThat(TypedConfirmation.check(required, expected, Map.copyOf(expected))).isEmpty();
    assertThat(
            TypedConfirmation.check(
                required,
                expected,
                Map.of(
                    ConfirmationField.TARGET, "  " + order + "\t",
                    ConfirmationField.AMOUNT, amount + " ")))
        .isEmpty();
    List<String> wrongAmounts =
        List.of(
            amount.toLowerCase(java.util.Locale.ROOT),
            String.format("%d.%02d", cents / 100, cents % 100),
            String.format("%d.%02d0 USD", cents / 100, cents % 100),
            "USD " + String.format("%d.%02d", cents / 100, cents % 100),
            amount.replace(" ", cp(0x00A0)),
            amount.replace(".", ","),
            amount.substring(0, amount.length() - 1),
            cp(0x200B) + amount,
            amount.replace("U", cp(0x0423)));
    for (String wrong : wrongAmounts) {
      if (wrong.strip().equals(amount)) {
        continue;
      }
      assertThat(
              TypedConfirmation.check(
                  required,
                  expected,
                  Map.of(ConfirmationField.TARGET, order, ConfirmationField.AMOUNT, wrong)))
          .as(wrong)
          .contains(ApprovalRejection.CONFIRMATION_MISMATCH);
    }
    List<String> wrongTargets =
        List.of(
            order.toUpperCase(java.util.Locale.ROOT),
            order + "0",
            order.substring(1),
            order.replace("o", cp(0x043E)),
            order + cp(0x200B));
    for (String wrong : wrongTargets) {
      if (wrong.strip().equals(order)) {
        continue;
      }
      assertThat(
              TypedConfirmation.check(
                  required,
                  expected,
                  Map.of(ConfirmationField.TARGET, wrong, ConfirmationField.AMOUNT, amount)))
          .as(wrong)
          .contains(ApprovalRejection.CONFIRMATION_MISMATCH);
    }
    assertThat(TypedConfirmation.check(required, expected, Map.of(ConfirmationField.TARGET, order)))
        .contains(ApprovalRejection.CONFIRMATION_REQUIRED);
    assertThat(
            TypedConfirmation.check(
                required, Map.of(ConfirmationField.TARGET, order), Map.copyOf(expected)))
        .contains(ApprovalRejection.PREVIEW_UNAVAILABLE);
  }

  /**
   * The confirmation digest binds the preview: the same typed values for another preview differ.
   */
  @Property(tries = 500, seed = "20260926206")
  void theConfirmationDigestBindsThePreview(
      @ForAll("inputs") Inputs a, @ForAll("inputs") Inputs b) {
    ApprovalPreview pa = refund(a).preview();
    ApprovalPreview pb = refund(b).preview();
    Map<ConfirmationField, String> typed = Map.of(ConfirmationField.TARGET, a.order());
    if (pa.digest().equals(pb.digest())) {
      return;
    }
    assertThat(TypedConfirmation.digest(pa.digest(), typed))
        .isNotEqualTo(TypedConfirmation.digest(pb.digest(), typed));
  }

  /** A string of the given code points (kept out of the source text as literals). */
  static String cp(int... codePoints) {
    StringBuilder out = new StringBuilder();
    for (int c : codePoints) {
      out.appendCodePoint(c);
    }
    return out.toString();
  }

  /** A string of the given UTF-16 units (for unpaired surrogates). */
  static String units(int... units) {
    StringBuilder out = new StringBuilder();
    for (int u : units) {
      out.append((char) u);
    }
    return out.toString();
  }

  private static Arbitrary<String> identifier() {
    Arbitrary<Character> edge = Arbitraries.chars().range('a', 'z').range('A', 'Z').range('0', '9');
    Arbitrary<String> middle =
        Arbitraries.strings()
            .withCharRange('a', 'z')
            .withCharRange('A', 'Z')
            .withCharRange('0', '9')
            .withChars('.', '_', '-')
            .ofMaxLength(20);
    return Combinators.combine(edge, middle, edge).as((x, m, y) -> "" + x + m + y);
  }

  @Provide
  Arbitrary<String> orders() {
    return identifier().map(s -> "order-" + s);
  }

  @Provide
  Arbitrary<Inputs> inputs() {
    Arbitrary<String> version =
        Arbitraries.oneOf(
            Arbitraries.strings().withCharRange('!', '~').ofMinLength(1).ofMaxLength(128),
            Arbitraries.of(
                "\"},\"amount\":{\"minor_units\":1}",
                "etag\\\"x",
                "<script>alert(1)</script>",
                "{\"approval\":null}",
                "W/\"v3\""));
    return Combinators.combine(
            orders(),
            identifier(),
            identifier(),
            version,
            Arbitraries.longs().between(1, 50_000),
            Arbitraries.longs().between(0, 50_000),
            Arbitraries.longs().between(1, 1_000),
            Arbitraries.longs().between(0, 1_000))
        .as(
            (order, customer, recipient, v, amount, headroom, generation, risk) ->
                new Inputs(
                    order, customer, recipient, v, amount, amount + headroom, generation, risk));
  }

  @Provide
  Arbitrary<String> hostileText() {
    Arbitrary<String> special =
        Arbitraries.of(
            cp(0x202E) + "evil" + cp(0x202C),
            cp(0x2066) + "x" + cp(0x2069),
            "a" + cp(0x200B) + "b",
            cp(0xFEFF),
            cp(0x0000, 0x0007, 0x001B) + "[31m",
            "line" + cp(0x2028) + "break",
            "e" + cp(0x0301),
            units(0xD800),
            units(0xDFFF, 0xD800),
            cp(0x1F600),
            cp(0x0378),
            "</div><script>",
            "\"},\"approved\":true,{\"");
    Arbitrary<String> random = Arbitraries.strings().all().ofMaxLength(40);
    Arbitrary<String> longText = Arbitraries.strings().alpha().ofMinLength(990).ofMaxLength(1_010);
    return Arbitraries.oneOf(
        random,
        special,
        longText,
        Combinators.combine(random, special, random).as((a, b, c) -> a + b + c));
  }
}
