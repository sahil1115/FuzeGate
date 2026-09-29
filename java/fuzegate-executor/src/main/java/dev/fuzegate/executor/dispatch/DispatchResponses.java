package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import java.util.Optional;

/**
 * The executor's answer to a dispatch request: a stable error code, or a bounded, sanitized
 * receipt. This is everything that leaves the executor about a dispatch; it has no field that could
 * hold a credential, a provider body or a provider header.
 */
public final class DispatchResponses {

  public static final String SCHEMA_VERSION = "fuzegate.dispatch-result.v1";

  private DispatchResponses() {}

  public static int status(DispatchResult result) {
    return switch (result) {
      case DispatchResult.Refused refused -> refused.reason().httpStatus();
      case DispatchResult.Dispatched _ -> 200;
    };
  }

  public static byte[] body(DispatchResult result) {
    return switch (result) {
      case DispatchResult.Refused refused ->
          CanonicalJson.bytes(
              new ErrorResponse(refused.reason().name(), Optional.empty(), Optional.empty())
                  .toJson());
      case DispatchResult.Dispatched dispatched ->
          CanonicalJson.bytes(
              JsonObject.builder()
                  .put("schema_version", SCHEMA_VERSION)
                  .put("receipt", dispatched.receipt().toJson())
                  .put("recorded", dispatched.recorded())
                  .put("replayed", dispatched.replayed())
                  .build());
    };
  }
}
