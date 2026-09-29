package dev.fuzegate.provider;

import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Audit API, reachable only with the audit key. Tests use it as the independent oracle: a FuzeGate
 * response is never taken as proof of what the protected system saw. It also stands in for the
 * provider's back office settling asynchronous refunds (TEST-ONLY; FuzeGate never holds this key).
 */
@RestController
class AuditController {

  private final AccessLog accessLog;

  AuditController(AccessLog accessLog) {
    this.accessLog = accessLog;
  }

  @GetMapping("/provider/v1/audit/access-log")
  List<Map<String, Object>> accessLog() {
    return accessLog.entries();
  }

  @GetMapping("/provider/v1/audit/refunds")
  List<Map<String, Object>> refunds() {
    return accessLog.refunds();
  }

  /** TEST-ONLY back office: completes ({@code complete}) or fails ({@code fail}) a pending job. */
  @PostMapping("/provider/v1/audit/jobs/{jobId}/{result}")
  ResponseEntity<Void> settleJob(@PathVariable String jobId, @PathVariable String result) {
    if (!jobId.matches("job-[0-9a-f-]{36}")
        || !(result.equals("complete") || result.equals("fail"))) {
      return ResponseEntity.badRequest().build();
    }
    return accessLog.settleJob(jobId, result.equals("complete"))
        ? ResponseEntity.noContent().build()
        : ResponseEntity.status(HttpStatus.CONFLICT).build();
  }
}
