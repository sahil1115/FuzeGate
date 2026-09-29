package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Typed confirmation of key fields (AT-APPR-05). The approver must type every required field, and
 * each value must equal the trusted value exactly after trimming surrounding white space: no case
 * folding, no numeric reinterpretation ({@code 45 USD} is not {@code 45.00 USD}), no partial match.
 * A browser checkbox or a header is never a confirmation.
 */
public final class TypedConfirmation {

  private TypedConfirmation() {}

  /**
   * Checks submitted values against the expected ones.
   *
   * @return empty when every required field matches; otherwise the rejection
   */
  public static Optional<ApprovalRejection> check(
      List<ConfirmationField> required,
      Map<ConfirmationField, String> expected,
      Map<ConfirmationField, String> submitted) {
    for (ConfirmationField field : required) {
      String want = expected.get(field);
      if (want == null) {
        return Optional.of(ApprovalRejection.PREVIEW_UNAVAILABLE);
      }
      String got = submitted.get(field);
      if (got == null || got.isBlank()) {
        return Optional.of(ApprovalRejection.CONFIRMATION_REQUIRED);
      }
      if (!got.strip().equals(want)) {
        return Optional.of(ApprovalRejection.CONFIRMATION_MISMATCH);
      }
    }
    return Optional.empty();
  }

  /** Digest of what was confirmed, bound to the preview it confirmed (recorded with the vote). */
  public static Digest digest(Digest preview, Map<ConfirmationField, String> confirmed) {
    JsonObject.Builder fields = JsonObject.builder();
    confirmed.forEach((field, value) -> fields.put(field.name(), value.strip()));
    return Digests.of(
        DigestDomain.APPROVAL_CONFIRMATION,
        JsonObject.builder().put("preview", preview.value()).put("fields", fields.build()).build());
  }
}
