package dev.fuzegate.control.approval;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.control.store.Sql;
import dev.fuzegate.domain.approval.ApprovalPreview;
import dev.fuzegate.domain.approval.ApprovalRules;
import dev.fuzegate.domain.approval.UnverifiedText;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * What an approver is shown: the trusted preview and its digest, the request's state and votes,
 * and, separately and labelled, the agent's unverified rationale. There is no grant, signature,
 * nonce or bearer material in it, and there is no field or route that could override a denial or
 * amend a task contract.
 *
 * @param approvalId request id
 * @param json the document
 */
public record ApprovalView(String approvalId, JsonObject json) {

  static ApprovalView of(
      Map<String, Object> row, ApprovalPreview preview, List<ApprovalRules.Vote> votes) {
    String id = (String) row.get("approval_id");
    JsonObject.Builder out =
        JsonObject.builder()
            .put("approval_id", id)
            .put("status", (String) row.get("status"))
            .putIfPresent(
                "status_reason",
                Optional.ofNullable((String) row.get("status_reason")),
                JsonString::new)
            .put("created_at", Timestamps.format(Sql.instant(row.get("created_at"))))
            .put("expires_at", Timestamps.format(Sql.instant(row.get("expires_at"))))
            .put("approvals_required", ((Number) row.get("approvals_required")).longValue())
            .put(
                "votes",
                new JsonArray(
                    votes.stream()
                        .map(
                            v ->
                                (JsonValue)
                                    JsonObject.builder()
                                        .put("approver_id", v.approver().value())
                                        .put("decision", v.decision().name())
                                        .build())
                        .toList()))
            .put("trusted_preview", preview.body())
            .put("trusted_preview_digest", preview.digest().value());
    Object rationale = row.get("rationale");
    if (rationale instanceof String text) {
      out.put(
          "unverified_agent_rationale",
          JsonObject.builder().put("label", UnverifiedText.LABEL).put("text", text).build());
    }
    return new ApprovalView(id, out.build());
  }
}
