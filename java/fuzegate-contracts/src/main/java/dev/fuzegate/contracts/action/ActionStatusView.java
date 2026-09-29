package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ReleaseStatus;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.List;
import java.util.Optional;

/**
 * Agent-facing action status. Deliberately minimal: it never contains grants, envelopes, digests of
 * other tasks, credentials or internal reason codes that reveal another task's existence.
 *
 * @param actionId action
 * @param state execution state
 * @param releaseStatus response-release status (separate from execution outcome)
 * @param reasonCode sanitized agent-facing reason, if any
 * @param result the released result, only while the response is RELEASED (Phase 10)
 */
public record ActionStatusView(
    ActionId actionId,
    ActionState state,
    ReleaseStatus releaseStatus,
    Optional<String> reasonCode,
    Optional<RefundResult> result) {

  public static final String SCHEMA_VERSION = "fuzegate.action-status.v1";

  /**
   * Every reason code a status can carry (derived from the recorded state and release status only;
   * never an internal reason). Listed in the OpenAPI document for the agent SDKs (Phase 15).
   */
  public static final List<String> REASON_CODES =
      List.of(
          "APPROVAL_PENDING",
          "ACTION_DENIED",
          "ACTION_CANCELLED",
          "NO_EFFECT",
          "OUTCOME_UNKNOWN",
          "RESPONSE_WITHHELD");

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ActionStatus", "Agent-facing status; never contains grants or secrets.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("action_id", Types.identifier("Action id."))
          .required("state", Types.enumOf(ActionState.class, "Execution state."))
          .required("release_status", Types.enumOf(ReleaseStatus.class, "Response-release status."))
          .optional("reason_code", Types.reasonCode("Sanitized agent-facing reason."))
          .optional("result", RefundResult.SCHEMA)
          .build();

  public ActionStatusView {
    Checks.present(actionId, "action_id");
    Checks.present(state, "state");
    Checks.present(releaseStatus, "release_status");
    Checks.present(reasonCode, "reason_code");
    reasonCode.ifPresent(
        c -> Checks.rule(Types.REASON_CODE.matcher(c).matches(), "reason_code", "format"));
    Checks.present(result, "result");
    Checks.rule(
        result.isEmpty() || releaseStatus == ReleaseStatus.RELEASED,
        "result",
        "only a released response carries a result");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("action_id", actionId.value())
        .put("state", state.wire())
        .put("release_status", releaseStatus.wire())
        .putIfPresent("reason_code", reasonCode, JsonString::new)
        .putIfPresent("result", result, RefundResult::toJson)
        .build();
  }

  public static ActionStatusView fromFields(Fields f) {
    return new ActionStatusView(
        new ActionId(f.string("action_id")),
        f.enumValue("state", ActionState.class),
        f.enumValue("release_status", ReleaseStatus.class),
        f.optString("reason_code"),
        f.optObject("result", RefundResult::fromFields));
  }
}
