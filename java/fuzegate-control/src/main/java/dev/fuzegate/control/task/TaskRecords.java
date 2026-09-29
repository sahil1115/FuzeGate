package dev.fuzegate.control.task;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.EventId;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLifecycleEvent;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.control.store.Sql;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Reads and writes trusted task records for the control plane. Stored contract and template bytes
 * are re-validated and their digests recomputed, so a corrupted row can never widen scope; every
 * read is tenant-scoped and a foreign task is NOT_FOUND.
 */
final class TaskRecords {

  /**
   * A task's current trusted state.
   *
   * @param state lifecycle state
   * @param generation lifecycle generation
   * @param contract current contract version
   */
  record Current(TaskLifecycleState state, long generation, TaskContract contract) {}

  private TaskRecords() {}

  static Current current(Connection c, TenantId tenant, String taskId, boolean lock)
      throws SQLException {
    Optional<Map<String, Object>> row =
        Sql.row(
            c,
            "select t.lifecycle_state, t.lifecycle_generation, t.current_contract_version,"
                + " v.contract_digest, v.canonical_body from fuzegate.tasks t"
                + " join fuzegate.task_contract_versions v on v.task_id = t.task_id"
                + " and v.contract_version = t.current_contract_version"
                + " where t.task_id = ? and t.tenant_id = ?"
                + (lock ? " for update of t" : ""),
            taskId,
            tenant.value());
    if (row.isEmpty()) {
      throw new ControlRejectedException(ApprovalRejection.NOT_FOUND);
    }
    TaskContract contract = contract(row.get());
    if (contract.contractVersion()
            != ((Number) row.get().get("current_contract_version")).longValue()
        || !contract.tenant().equals(tenant)
        || !contract.taskId().value().equals(taskId)) {
      throw new IllegalStateException("stored task contract failed integrity checks");
    }
    return new Current(
        TaskLifecycleState.valueOf((String) row.get().get("lifecycle_state")),
        ((Number) row.get().get("lifecycle_generation")).longValue(),
        contract);
  }

  static TaskContract contract(Map<String, Object> row) {
    TaskContract contract =
        Contracts.parseTrusted(
            (byte[]) row.get("canonical_body"), TaskContract.SCHEMA, TaskContract::fromFields);
    if (!contract.contractDigest().value().equals(row.get("contract_digest"))) {
      throw new IllegalStateException("stored task contract failed its digest check");
    }
    return contract;
  }

  static TaskTemplate template(Connection c, TenantId tenant, TemplateId id, long version)
      throws SQLException {
    Map<String, Object> row =
        Sql.row(
                c,
                "select template_digest, canonical_body from fuzegate.task_templates"
                    + " where tenant_id = ? and template_id = ? and template_version = ?"
                    + " and status = 'REVIEWED'",
                tenant.value(),
                id.value(),
                version)
            .orElseThrow(() -> new ControlRejectedException(ApprovalRejection.NOT_FOUND));
    TaskTemplate template =
        Contracts.parseTrusted(
            (byte[]) row.get("canonical_body"), TaskTemplate.SCHEMA, TaskTemplate::fromFields);
    if (!template.digest().value().equals(row.get("template_digest"))
        || !template.tenant().equals(tenant)
        || !template.id().equals(id)
        || template.version() != version) {
      throw new IllegalStateException("stored task template failed integrity checks");
    }
    return template;
  }

  static TaskTemplate templateOf(Connection c, TaskContract contract) throws SQLException {
    TaskTemplate template =
        template(
            c,
            contract.tenant(),
            contract.provenance().template(),
            contract.provenance().templateVersion());
    if (!template.digest().equals(contract.provenance().templateDigest())) {
      throw new ControlRejectedException(ApprovalRejection.TEMPLATE_BOUNDS);
    }
    return template;
  }

  static void insertVersion(Connection c, TaskContract contract) throws SQLException {
    Sql.update(
        c,
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, ?, ?, ?, ?, ?, ?)",
        contract.taskId().value(),
        contract.contractVersion(),
        contract.tenant().value(),
        contract.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        contract.environment().name(),
        CanonicalJson.bytes(contract.toJson()));
  }

  static void event(
      Connection c,
      TaskContract contract,
      Optional<TaskLifecycleState> from,
      TaskLifecycleState to,
      long fromGeneration,
      TaskActor actor,
      String reason,
      Instant now)
      throws SQLException {
    TaskLifecycleEvent event =
        new TaskLifecycleEvent(
            new EventId("evt-" + UUID.randomUUID()),
            contract.tenant(),
            contract.taskId(),
            contract.contractVersion(),
            from,
            to,
            fromGeneration,
            fromGeneration + 1,
            actor,
            reason,
            Optional.empty(),
            now);
    Sql.update(
        c,
        "insert into fuzegate.task_lifecycle_events (event_id, tenant_id, task_id,"
            + " contract_version, from_state, to_state, from_generation, to_generation,"
            + " actor_type, actor_id, reason_code, occurred_at, canonical_body)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        event.id().value(),
        event.tenant().value(),
        event.task().value(),
        event.contractVersion(),
        from.map(Enum::name).orElse(null),
        to.name(),
        event.fromGeneration(),
        event.toGeneration(),
        actor.type().name(),
        actor.principal().map(PrincipalId::value).orElse(null),
        reason,
        now,
        CanonicalJson.bytes(event.toJson()));
  }

  /** The principal who authored a task, for separation of duties (empty for a model draft). */
  static Optional<PrincipalId> author(Connection c, TaskContract contract) throws SQLException {
    Optional<Map<String, Object>> draft =
        Sql.row(
            c,
            "select author_id from fuzegate.task_drafts where task_id = ? and tenant_id = ?",
            contract.taskId().value(),
            contract.tenant().value());
    if (draft.isPresent()) {
      return Optional.of(new PrincipalId((String) draft.get().get("author_id")));
    }
    TaskActor createdBy = contract.provenance().createdBy();
    return createdBy.type() == TaskActorType.AUTHORIZED_HUMAN
        ? createdBy.principal()
        : Optional.empty();
  }

  static Digest digestOf(Map<String, Object> row, String column) {
    return new Digest((String) row.get(column));
  }
}
