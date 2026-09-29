package dev.fuzegate.domain.approval;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Typed confirmation (AT-APPR-05) and unverified text sanitization (AT-APPR-01). */
class TypedConfirmationTest {

  private static final List<ConfirmationField> BOTH =
      List.of(ConfirmationField.TARGET, ConfirmationField.AMOUNT);
  private static final Map<ConfirmationField, String> EXPECTED =
      Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "45.00 USD");

  @Test
  @Tag("AT-APPR-05")
  void exactValuesAfterTrimmingAreAccepted() {
    assertThat(
            TypedConfirmation.check(
                BOTH,
                EXPECTED,
                Map.of(
                    ConfirmationField.TARGET,
                    " order-A-1 ",
                    ConfirmationField.AMOUNT,
                    "45.00 USD")))
        .isEmpty();
  }

  @Test
  @Tag("AT-APPR-05")
  void anythingElseIsRefused() {
    for (Map<ConfirmationField, String> submitted :
        List.of(
            Map.<ConfirmationField, String>of(),
            Map.of(ConfirmationField.TARGET, "order-A-1"),
            Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, ""),
            Map.of(ConfirmationField.TARGET, "ORDER-A-1", ConfirmationField.AMOUNT, "45.00 USD"),
            Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "45 USD"),
            Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "45.00"),
            Map.of(ConfirmationField.TARGET, "order-A-", ConfirmationField.AMOUNT, "45.00 USD"),
            Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "4500 USD"))) {
      assertThat(TypedConfirmation.check(BOTH, EXPECTED, submitted))
          .as(submitted.toString())
          .isPresent();
    }
  }

  @Test
  void theConfirmationDigestBindsThePreviewAndTheValues() {
    ApprovalPreview preview = new ApprovalFixture().build().preview();
    ApprovalFixture other = new ApprovalFixture();
    other.amountMinor = 2_600;
    assertThat(TypedConfirmation.digest(preview.digest(), EXPECTED))
        .isNotEqualTo(TypedConfirmation.digest(other.build().preview().digest(), EXPECTED))
        .isEqualTo(TypedConfirmation.digest(preview.digest(), EXPECTED));
  }

  @Test
  @Tag("AT-APPR-01")
  void unverifiedTextIsSanitizedBoundedAndLabelled() {
    String rlo = new String(Character.toChars(0x202E));
    String rlm = new String(Character.toChars(0x200F));
    String bell = new String(Character.toChars(0x07));
    String hostile =
        "Approve" + rlo + " now " + bell + " <script>x</script> " + rlm + "a".repeat(2_000);
    UnverifiedText text = UnverifiedText.of(Optional.of(hostile)).orElseThrow();
    assertThat(text.truncated()).isTrue();
    assertThat(text.text().codePointCount(0, text.text().length()))
        .isEqualTo(UnverifiedText.MAX_CODE_POINTS);
    assertThat(text.text()).doesNotContain(rlo).doesNotContain(bell).doesNotContain(rlm);
    // Markup is kept as inert text; the preview never contains it and consumers render text.
    assertThat(text.text()).contains("<script>");
    assertThat(UnverifiedText.LABEL).startsWith("UNVERIFIED");
    assertThat(UnverifiedText.of(Optional.empty())).isEmpty();
    assertThat(UnverifiedText.of(Optional.of("short")).orElseThrow().truncated()).isFalse();
  }
}
