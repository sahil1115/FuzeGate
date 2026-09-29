package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;

/**
 * A deterministic, trusted preview of one exact action (AT-APPR-01). The body is built only from
 * the resolved action, the authoritative protected-system state, the bound mutable state, the
 * policy decision and the approval requirement; equal inputs give byte-identical bodies and the
 * same digest. Agent rationale is never part of it (see {@link UnverifiedText}).
 *
 * @param body canonical preview document
 * @param confirmationValues the exact values an approver must type for each confirmation field
 */
public record ApprovalPreview(JsonObject body, Map<ConfirmationField, String> confirmationValues) {

  public static final String SCHEMA_VERSION = "fuzegate.approval-preview.v1";

  public ApprovalPreview {
    confirmationValues = Map.copyOf(new EnumMap<>(confirmationValues));
  }

  public Digest digest() {
    return Digests.of(DigestDomain.APPROVAL_PREVIEW, body);
  }

  public Optional<String> expected(ConfirmationField field) {
    return Optional.ofNullable(confirmationValues.get(field));
  }

  /**
   * Rebuilds a stored preview. The confirmation values are part of the body (under {@code
   * confirmation}), so a stored preview needs nothing else.
   */
  public static ApprovalPreview fromBody(JsonObject body) {
    Map<ConfirmationField, String> values = new EnumMap<>(ConfirmationField.class);
    body.get("confirmation")
        .map(JsonObject.class::cast)
        .ifPresent(
            c ->
                c.members()
                    .forEach(
                        (name, value) ->
                            values.put(
                                ConfirmationField.valueOf(name), ((JsonString) value).value())));
    return new ApprovalPreview(body, values);
  }
}
