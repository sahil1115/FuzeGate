package dev.fuzegate.broker.read;

import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.policy.decision.PolicyReason;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Append-only records of every authenticated support.read decision. A record is visible only to the
 * same tenant AND the same run that produced it; anything else is indistinguishable from a record
 * that does not exist (AT-ID-02).
 */
public final class AccessRecords {

  /** Outcome recorded for a read. */
  public enum Outcome {
    SERVED,
    DENIED,
    FAILED
  }

  /**
   * One decision to record.
   *
   * @param run authenticated caller
   * @param operation operation
   * @param requestId caller request id
   * @param requestDigest proposal digest
   * @param task bound task, if resolution succeeded
   * @param lifecycleGeneration bound generation, if resolution succeeded
   * @param resourceKind resource kind, if known
   * @param resourceId resource id, if known
   * @param outcome outcome
   * @param reason stable internal reason code (never returned to an agent as is)
   * @param policy policy bundle digest and revision, when a bundle decided
   */
  public record Entry(
      AuthenticatedRun run,
      Operation operation,
      RequestId requestId,
      Digest requestDigest,
      Optional<TaskBindingRef> task,
      Optional<Long> lifecycleGeneration,
      Optional<ResourceKind> resourceKind,
      Optional<ResourceId> resourceId,
      Outcome outcome,
      String reason,
      Optional<PolicyRef> policy) {}

  private final JdbcTemplate jdbc;

  public AccessRecords(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  /** Appends a record and returns its id. */
  public String append(Entry entry, Instant now) {
    String id = "ar-" + UUID.randomUUID();
    jdbc.update(
        "insert into fuzegate.access_records (record_id, tenant_id, workload_id, run_id,"
            + " initiating_principal, operation, request_id, request_digest, task_id,"
            + " contract_version, contract_digest, lifecycle_generation, resource_kind,"
            + " resource_id, outcome, reason_code, occurred_at, policy_bundle_digest,"
            + " policy_revision)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        id,
        entry.run().tenant().value(),
        entry.run().workload().value(),
        entry.run().run().value(),
        entry.run().principal().value(),
        entry.operation().wire(),
        entry.requestId().value(),
        entry.requestDigest().value(),
        entry.task().map(t -> t.taskId().value()).orElse(null),
        entry.task().map(t -> (int) t.contractVersion()).orElse(null),
        entry.task().map(t -> t.contractDigest().value()).orElse(null),
        entry.lifecycleGeneration().orElse(null),
        entry.resourceKind().map(Enum::name).orElse(null),
        entry.resourceId().map(ResourceId::value).orElse(null),
        entry.outcome().name(),
        entry.reason(),
        Timestamp.from(now),
        entry.policy().map(p -> p.bundleDigest().value()).orElse(null),
        entry.policy().map(PolicyRef::revision).orElse(null));
    return id;
  }

  /**
   * The code an agent may see for a stored internal reason: the same sanitized code the API
   * returned for that request, never the internal policy, authority or task detail.
   */
  static String agentFacing(String internal) {
    for (PolicyReason reason : PolicyReason.values()) {
      if (reason.name().equals(internal)) {
        return reason.agentFacingCode();
      }
    }
    return switch (internal) {
      case "SERVED", "RESOURCE_NOT_FOUND", "ACTION_NOT_ENABLED" -> internal;
      case "EXECUTOR_UNAVAILABLE", "EXECUTOR_REFUSED" -> "READ_FAILED";
      default -> "ACTION_DENIED";
    };
  }

  /** The record, only if it belongs to the caller's tenant and run. */
  public Optional<JsonObject> find(AuthenticatedRun caller, String recordId) {
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select record_id, operation, request_id, task_id, resource_kind, resource_id,"
                + " outcome, reason_code, occurred_at from fuzegate.access_records"
                + " where record_id = ? and tenant_id = ? and run_id = ?",
            recordId,
            caller.tenant().value(),
            caller.run().value());
    if (rows.isEmpty()) {
      return Optional.empty();
    }
    Map<String, Object> row = rows.get(0);
    JsonObject.Builder json =
        JsonObject.builder()
            .put("schema_version", "fuzegate.access-record.v1")
            .put("record_id", (String) row.get("record_id"))
            .put("operation", (String) row.get("operation"))
            .put("request_id", (String) row.get("request_id"))
            .put("outcome", (String) row.get("outcome"))
            .put("reason_code", agentFacing((String) row.get("reason_code")))
            .put("occurred_at", ((Timestamp) row.get("occurred_at")).toInstant().toString());
    if (row.get("task_id") != null) {
      json.put("task_id", (String) row.get("task_id"));
    }
    if (row.get("resource_kind") != null) {
      json.put("resource_kind", (String) row.get("resource_kind"));
      json.put("resource_id", (String) row.get("resource_id"));
    }
    return Optional.of(json.build());
  }
}
