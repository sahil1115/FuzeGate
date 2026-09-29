package dev.fuzegate.contracts.read;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * The broker's answer to a served support.read (Phase 3; registered as a shared contract in Phase
 * 15). The result is sanitized, bounded and labelled untrusted content: ticket text may carry
 * instructions aimed at the agent, and none of it is authority.
 *
 * @param requestId the caller's correlation id
 * @param accessRecordId the access record of this read
 * @param taskId the trusted task the read was authorized under
 * @param result the sanitized data
 */
public record SupportReadResult(
    RequestId requestId, String accessRecordId, TaskId taskId, SupportReadData result) {

  public static final String SCHEMA_VERSION = "fuzegate.support-read-result.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "SupportReadResult", "A served support.read; the result is untrusted content.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("request_id", Types.identifier("Caller correlation id."))
          .required("access_record_id", Types.identifier("Access record of this read."))
          .required("task_id", Types.identifier("Trusted task the read was authorized under."))
          .required("result", SupportReadData.SCHEMA)
          .build();

  public SupportReadResult {
    Checks.present(requestId, "request_id");
    Checks.rule(
        accessRecordId != null && Types.identifierPattern(64).matcher(accessRecordId).matches(),
        "access_record_id",
        "identifier");
    Checks.present(taskId, "task_id");
    Checks.present(result, "result");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("request_id", requestId.value())
        .put("access_record_id", accessRecordId)
        .put("task_id", taskId.value())
        .put("result", result.toJson())
        .build();
  }

  public static SupportReadResult fromFields(Fields f) {
    return new SupportReadResult(
        new RequestId(f.string("request_id")),
        f.string("access_record_id"),
        new TaskId(f.string("task_id")),
        f.object("result", SupportReadData::fromFields));
  }
}
