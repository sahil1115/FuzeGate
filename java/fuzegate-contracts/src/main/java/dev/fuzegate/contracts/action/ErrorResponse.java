package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * Agent-facing rejection. Carries only a stable code and a JSON Pointer; never echoes input values.
 *
 * @param code stable error code (e.g. a {@link dev.fuzegate.contracts.ViolationCode} name)
 * @param path JSON Pointer of the offending member, if applicable
 * @param requestId caller correlation id, if one was parsed
 */
public record ErrorResponse(String code, Optional<String> path, Optional<RequestId> requestId) {

  public static final String SCHEMA_VERSION = "fuzegate.error.v1";

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "ErrorResponse", "Rejection with a stable code; never echoes input values.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("error_code", Types.reasonCode("Stable error code."))
          .optional("path", Types.text(512, "JSON Pointer of the offending member."))
          .optional("request_id", Types.identifier("Caller correlation id."))
          .build();

  public ErrorResponse {
    Checks.rule(code != null && Types.REASON_CODE.matcher(code).matches(), "error_code", "format");
    Checks.present(path, "path");
    Checks.present(requestId, "request_id");
  }

  public static ErrorResponse of(ContractViolation violation) {
    return new ErrorResponse(
        violation.code().name(),
        Optional.of(violation.path()).filter(p -> !p.isEmpty()),
        Optional.empty());
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("error_code", code)
        .putIfPresent("path", path, JsonString::new)
        .putIfPresent("request_id", requestId, Wire::id)
        .build();
  }

  public static ErrorResponse fromFields(Fields f) {
    return new ErrorResponse(
        f.string("error_code"), f.optString("path"), f.optString("request_id").map(RequestId::new));
  }
}
