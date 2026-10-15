package dev.fuzegate.broker.task;

import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskBinding;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Reads trusted task assignment and state (TINV-05). Bindings are the stored, trusted records for
 * this exact run; a caller's task reference is never used to look anything up except as a hint
 * checked against them. Stored contract bytes are re-validated and their digest recomputed, so a
 * corrupted row can never widen scope.
 */
public final class TaskAssignments {

  /**
   * A task's trusted current state together with its current contract.
   *
   * @param snapshot lifecycle state, generation, version and validity
   * @param contract the current contract version
   */
  public record CurrentTask(TaskSnapshot snapshot, TaskContract contract) {}

  private final JdbcTemplate jdbc;

  public TaskAssignments(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  /** Unrevoked bindings stored for exactly this tenant, workload and run. */
  public List<TaskBinding> bindingsFor(AuthenticatedRun run) {
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select canonical_body, task_id, tenant_id, workload_id, run_id, initiating_principal,"
                + " environment from fuzegate.task_bindings where tenant_id = ? and"
                + " workload_id = ? and run_id = ? and revoked_at is null",
            run.tenant().value(),
            run.workload().value(),
            run.run().value());
    List<TaskBinding> bindings = new ArrayList<>();
    for (Map<String, Object> row : rows) {
      TaskBinding binding =
          Contracts.parseTrusted(
              (byte[]) row.get("canonical_body"), TaskBinding.SCHEMA, TaskBinding::fromFields);
      boolean consistent =
          binding.task().value().equals(row.get("task_id"))
              && binding.tenant().value().equals(row.get("tenant_id"))
              && binding.workload().value().equals(row.get("workload_id"))
              && binding.run().value().equals(row.get("run_id"))
              && binding.initiatingPrincipal().value().equals(row.get("initiating_principal"))
              && binding.environment().name().equals(row.get("environment"));
      if (consistent) {
        bindings.add(binding);
      }
    }
    return bindings;
  }

  /**
   * Whether the caller's authority to act held when observed, read in ONE statement (one snapshot).
   * The workload must be ACTIVE and registered to this tenant, and the run ACTIVE for exactly this
   * tenant and workload and inside its window: the registry conditions authentication checks (the
   * token itself is not re-verified here). The tenant's kill state must be LIVE with a lease
   * current at that very generation ({@code kill_lease_current}, the executor's own predicate), and
   * no restore fence may be up ({@code recovery_status()} OPEN, the readiness probe's predicate). A
   * missing kill state, workload, run, lease or fence row is not authority. A failed read throws,
   * so it is never reported as authority. It is an observation at one moment, not a grant: a change
   * committed after it is not seen, and every proposal is decided again by the action transaction.
   */
  public boolean currentAuthority(AuthenticatedRun run) {
    Boolean current =
        jdbc.queryForObject(
            "select coalesce(("
                + "select k.state = 'LIVE'"
                + " and fuzegate.kill_lease_current(k.tenant_id, k.generation)"
                + " and exists (select 1 from fuzegate.workloads wl where wl.workload_id = ?"
                + " and wl.tenant_id = k.tenant_id and wl.status = 'ACTIVE')"
                + " and exists (select 1 from fuzegate.runs r where r.run_id = ?"
                + " and r.tenant_id = k.tenant_id and r.workload_id = ? and r.status = 'ACTIVE'"
                + " and r.started_at <= clock_timestamp() and r.expires_at > clock_timestamp())"
                + " and coalesce((select f.state = 'OPEN' from fuzegate.recovery_status() f),"
                + " false)"
                + " from fuzegate.kill_switches k where k.tenant_id = ?), false)",
            Boolean.class,
            run.workload().value(),
            run.run().value(),
            run.workload().value(),
            run.tenant().value());
    return Boolean.TRUE.equals(current);
  }

  /** The task's current trusted state, only if it belongs to {@code tenant}. */
  public Optional<CurrentTask> current(TenantId tenant, TaskId task) {
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select t.lifecycle_state, t.lifecycle_generation, t.current_contract_version,"
                + " v.contract_digest, v.canonical_body from fuzegate.tasks t"
                + " join fuzegate.task_contract_versions v on v.task_id = t.task_id"
                + " and v.contract_version = t.current_contract_version"
                + " where t.task_id = ? and t.tenant_id = ?",
            task.value(),
            tenant.value());
    if (rows.isEmpty()) {
      return Optional.empty();
    }
    Map<String, Object> row = rows.get(0);
    TaskContract contract =
        Contracts.parseTrusted(
            (byte[]) row.get("canonical_body"), TaskContract.SCHEMA, TaskContract::fromFields);
    Digest stored = new Digest((String) row.get("contract_digest"));
    long version = ((Number) row.get("current_contract_version")).longValue();
    if (!contract.contractDigest().equals(stored)
        || !contract.taskId().equals(task)
        || !contract.tenant().equals(tenant)
        || contract.contractVersion() != version) {
      throw new IllegalStateException("stored task contract failed integrity checks");
    }
    TaskSnapshot snapshot =
        new TaskSnapshot(
            task,
            contract.tenant(),
            TaskLifecycleState.valueOf((String) row.get("lifecycle_state")),
            ((Number) row.get("lifecycle_generation")).longValue(),
            version,
            stored,
            contract.environment(),
            contract.validity().notBefore(),
            contract.validity().expiresAt());
    return Optional.of(new CurrentTask(snapshot, contract));
  }
}
