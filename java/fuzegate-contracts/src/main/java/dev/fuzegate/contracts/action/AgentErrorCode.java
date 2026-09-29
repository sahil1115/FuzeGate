package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.ViolationCode;
import java.util.ArrayList;
import java.util.List;

/**
 * The agent-facing error codes of the broker API (Phase 15 catalogue), each with the HTTP status it
 * is answered with and the category an agent SDK maps it to. Codes are sanitized: none reveals
 * another task's or tenant's existence, an internal reason, an approver or a provider detail.
 *
 * <p>The category follows the HTTP status; the code refines it. A code is listed with the status it
 * is normally answered with: {@code UNSUPPORTED_ACTION} is both a 400 contract violation and a 403
 * denial, and an executor rejection passes its code through with 403. Every {@link ViolationCode}
 * is a 400 INVALID_REQUEST. The broker's module tests check that every agent-facing code it can
 * emit is listed here, and the SDK contract tests check that both SDKs map every entry to its
 * category. An SDK never treats an unlisted code as success.
 */
public enum AgentErrorCode {
  UNSUPPORTED_OPERATION("UNSUPPORTED_OPERATION", 400, Category.INVALID_REQUEST),
  UNAUTHENTICATED("UNAUTHENTICATED", 401, Category.UNAUTHENTICATED),
  TASK_UNAVAILABLE("TASK_UNAVAILABLE", 403, Category.TASK),
  TASK_NOT_ACTIVE("TASK_NOT_ACTIVE", 403, Category.TASK),
  TASK_ENVIRONMENT_MISMATCH("TASK_ENVIRONMENT_MISMATCH", 403, Category.TASK),
  TASK_STATE_CHANGED("TASK_STATE_CHANGED", 403, Category.TASK),
  TASK_SCOPE_VIOLATION("TASK_SCOPE_VIOLATION", 403, Category.TASK),
  TASK_LIMIT_EXCEEDED("TASK_LIMIT_EXCEEDED", 403, Category.TASK),
  ACTION_DENIED("ACTION_DENIED", 403, Category.DENIED),
  ACTION_NOT_ENABLED("ACTION_NOT_ENABLED", 403, Category.DENIED),
  APPROVAL_REQUIRED("APPROVAL_REQUIRED", 403, Category.DENIED),
  BUDGET_EXCEEDED("BUDGET_EXCEEDED", 403, Category.DENIED),
  PRECONDITION_FAILED("PRECONDITION_FAILED", 403, Category.DENIED),
  TARGET_CHANGED("TARGET_CHANGED", 403, Category.DENIED),
  UNSUPPORTED_ACTION_DENIED("UNSUPPORTED_ACTION", 403, Category.DENIED),
  TARGET_UNAVAILABLE_DENIED("TARGET_UNAVAILABLE", 403, Category.DENIED),
  RELEASE_DENIED("RELEASE_DENIED", 403, Category.DENIED),
  NOT_FOUND("NOT_FOUND", 404, Category.NOT_FOUND),
  RESOURCE_NOT_FOUND("RESOURCE_NOT_FOUND", 404, Category.NOT_FOUND),
  IDEMPOTENCY_CONFLICT("IDEMPOTENCY_CONFLICT", 409, Category.CONFLICT),
  RATE_LIMITED("RATE_LIMITED", 429, Category.RATE_LIMITED),
  READ_FAILED("READ_FAILED", 502, Category.UNAVAILABLE),
  SERVICE_UNAVAILABLE("SERVICE_UNAVAILABLE", 503, Category.UNAVAILABLE),
  SERVICE_NOT_CONFIGURED("SERVICE_NOT_CONFIGURED", 503, Category.UNAVAILABLE),
  ACTION_UNAVAILABLE("ACTION_UNAVAILABLE", 503, Category.UNAVAILABLE),
  TARGET_UNAVAILABLE("TARGET_UNAVAILABLE", 503, Category.UNAVAILABLE),
  APPROVAL_UNAVAILABLE("APPROVAL_UNAVAILABLE", 503, Category.UNAVAILABLE),
  POLICY_UNAVAILABLE("POLICY_UNAVAILABLE", 503, Category.UNAVAILABLE),
  BUDGET_UNAVAILABLE("BUDGET_UNAVAILABLE", 503, Category.UNAVAILABLE),
  RELEASE_HELD("RELEASE_HELD", 503, Category.UNAVAILABLE),
  RELEASE_UNAVAILABLE("RELEASE_UNAVAILABLE", 503, Category.UNAVAILABLE);

  /** What an agent SDK makes of a code. */
  public enum Category {
    /** The proposal broke the contract; nothing was recorded. Fix the request. */
    INVALID_REQUEST,
    /** No valid workload identity (expired, revoked, contained or wrong audience). */
    UNAUTHENTICATED,
    /** The trusted task does not permit this now; only trusted humans or workflows change it. */
    TASK,
    /** Denied by policy, authority, budget, release rules or a disabled operation. */
    DENIED,
    NOT_FOUND,
    /** The idempotency key was reused with a different request. */
    CONFLICT,
    RATE_LIMITED,
    /** A dependency is unavailable; FuzeGate failed closed. */
    UNAVAILABLE
  }

  /**
   * One catalogue entry.
   *
   * @param code wire code
   * @param status HTTP status it is answered with
   * @param category SDK category
   */
  public record Entry(String code, int status, Category category) {}

  private final String code;
  private final int status;
  private final Category category;

  AgentErrorCode(String code, int status, Category category) {
    this.code = code;
    this.status = status;
    this.category = category;
  }

  public String code() {
    return code;
  }

  public int status() {
    return status;
  }

  public Category category() {
    return category;
  }

  /** Every entry: the contract violations (400) first, then these codes, in declaration order. */
  public static List<Entry> catalogue() {
    List<Entry> entries = new ArrayList<>();
    for (ViolationCode v : ViolationCode.values()) {
      entries.add(new Entry(v.name(), 400, Category.INVALID_REQUEST));
    }
    for (AgentErrorCode c : values()) {
      entries.add(new Entry(c.code, c.status, c.category));
    }
    return List.copyOf(entries);
  }

  /** Whether {@code code} answered with {@code status} is a catalogued agent-facing code. */
  public static boolean listed(int status, String code) {
    return catalogue().stream().anyMatch(e -> e.status() == status && e.code().equals(code));
  }
}
