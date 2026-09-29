package dev.fuzegate.provider;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;

/** Append-only access log: the independent record of every request the provider received. */
public final class AccessLog {

  private final JdbcTemplate jdbc;

  AccessLog(DataSource dataSource) {
    this.jdbc = new JdbcTemplate(dataSource);
  }

  void record(
      String credential,
      String method,
      String tenant,
      String resourceKind,
      String resourceId,
      String outcome,
      int responseBytes) {
    jdbc.update(
        "insert into provider.access_log (credential, method, tenant_id, resource_kind,"
            + " resource_id, outcome, response_bytes) values (?, ?, ?, ?, ?, ?, ?)",
        credential,
        method,
        truncate(tenant),
        resourceKind,
        truncate(resourceId),
        outcome,
        responseBytes);
  }

  List<Map<String, Object>> entries() {
    return jdbc.queryForList(
        "select seq, at::text as at, credential, method, tenant_id, resource_kind, resource_id,"
            + " outcome, response_bytes from provider.access_log order by seq");
  }

  List<Map<String, Object>> refunds() {
    return jdbc.queryForList(
        "select refund_id, tenant_id, order_id, amount_minor, currency, payment_id,"
            + " idempotency_key, status, job_id, created_at::text as created_at"
            + " from provider.refund_states"
            + " order by created_at, refund_id");
  }

  /** Outcome of a cancellation request for a pending job. */
  enum CancelResult {
    CANCELLED,
    NOT_CANCELLABLE,
    ALREADY_SETTLED,
    NOT_FOUND
  }

  /**
   * Cancels a pending, cancellable asynchronous refund of this tenant (Phase 11): the job's outcome
   * is recorded as CANCELLED (append-only; the first outcome wins against a concurrent settlement)
   * and the refundable amount is given back. A cancelled job has no effect.
   */
  CancelResult cancelJob(String tenant, String jobId) {
    List<Map<String, Object>> job =
        jdbc.queryForList(
            "select status, job_cancellable from provider.refund_states"
                + " where tenant_id = ? and job_id = ?",
            tenant,
            jobId);
    if (job.isEmpty()) {
      return CancelResult.NOT_FOUND;
    }
    if (!"PENDING".equals(job.get(0).get("status"))) {
      return CancelResult.ALREADY_SETTLED;
    }
    if (!Boolean.TRUE.equals(job.get(0).get("job_cancellable"))) {
      return CancelResult.NOT_CANCELLABLE;
    }
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "insert into provider.refund_job_outcomes (job_id, status)"
                + " select r.job_id, 'CANCELLED' from provider.refunds r"
                + " where r.job_id = ? and r.tenant_id = ? and r.status = 'PENDING'"
                + " and r.job_cancellable"
                + " on conflict (job_id) do nothing returning job_id",
            jobId,
            tenant);
    if (rows.isEmpty()) {
      return CancelResult.ALREADY_SETTLED;
    }
    Map<String, Object> row =
        jdbc.queryForMap(
            "select order_id, amount_minor from provider.refunds where job_id = ?", jobId);
    jdbc.update(
        "update provider.orders set refunded_minor = refunded_minor - ?"
            + " where tenant_id = ? and order_id = ?",
        row.get("amount_minor"),
        tenant,
        row.get("order_id"));
    return CancelResult.CANCELLED;
  }

  /** The SHA-256 of the executor key the provider accepts now: the latest rotation, if any. */
  Optional<String> rotatedExecutorKey() {
    List<String> rows =
        jdbc.queryForList(
            "select key_sha256 from provider.executor_key_rotations order by seq desc limit 1",
            String.class);
    return rows.stream().findFirst();
  }

  /** Records a rotation of the executor key (append-only). */
  void rotateExecutorKey(String sha256Hex) {
    jdbc.update("insert into provider.executor_key_rotations (key_sha256) values (?)", sha256Hex);
  }

  /** Untrusted path values are stored bounded, never interpreted. */
  private static String truncate(String value) {
    return value == null || value.length() <= 128 ? value : value.substring(0, 128);
  }

  /**
   * TEST-ONLY back office: settles a pending asynchronous refund, completing it or failing it (a
   * failed job has no effect and gives the refundable amount back). Returns false when the job is
   * unknown or already settled.
   */
  boolean settleJob(String jobId, boolean complete) {
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "insert into provider.refund_job_outcomes (job_id, status)"
                + " select r.job_id, ? from provider.refunds r"
                + " where r.job_id = ? and r.status = 'PENDING'"
                + " on conflict (job_id) do nothing returning job_id",
            complete ? "COMPLETED" : "FAILED",
            jobId);
    if (rows.isEmpty()) {
      return false;
    }
    if (!complete) {
      Map<String, Object> row =
          jdbc.queryForMap(
              "select tenant_id, order_id, amount_minor from provider.refunds where job_id = ?",
              jobId);
      jdbc.update(
          "update provider.orders set refunded_minor = refunded_minor - ?"
              + " where tenant_id = ? and order_id = ?",
          row.get("amount_minor"),
          row.get("tenant_id"),
          row.get("order_id"));
    }
    return true;
  }
}
