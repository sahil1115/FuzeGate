package dev.fuzegate.broker.action;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.AgentErrorCode;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ReleaseStatus;
import dev.fuzegate.domain.budget.BudgetRejection;
import dev.fuzegate.domain.release.ReleaseRefusal;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.domain.task.TaskRejection;
import dev.fuzegate.policy.decision.PolicyReason;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 15: the agent-facing error catalogue the SDKs are built against ({@link AgentErrorCode},
 * exported in the OpenAPI document) lists every code the broker can answer an agent with, at the
 * status it is answered with. The broker's own sources are scanned, so a new code cannot reach an
 * agent SDK unlisted (where the SDK would only know its HTTP category).
 */
@Tag("AT-SDK-02")
class AgentErrorCodesTest {

  private static final Path SOURCES = Path.of("src/main/java/dev/fuzegate/broker");

  private static final Map<String, Integer> STATUSES =
      Map.of(
          "BAD_REQUEST", 400,
          "UNAUTHORIZED", 401,
          "FORBIDDEN", 403,
          "NOT_FOUND", 404,
          "CONFLICT", 409,
          "TOO_MANY_REQUESTS", 429,
          "BAD_GATEWAY", 502,
          "SERVICE_UNAVAILABLE", 503);

  private static final List<Pattern> EMITTED =
      List.of(
          // error(HttpStatus.X, "CODE", ...)
          Pattern.compile("error\\(\\s*HttpStatus\\.([A-Z_]+),\\s*\"([A-Z][A-Z0-9_]+)\""),
          // Outcome.error(403, "CODE") / Answer.error(503, "CODE")
          Pattern.compile("(?:Outcome|Answer)\\.error\\(\\s*(\\d{3}),\\s*\"([A-Z][A-Z0-9_]+)\""),
          // deny(action, from, "REASON", 503, "CODE")
          Pattern.compile("deny\\(\\s*[^;]*?,\\s*(\\d{3}),\\s*\"([A-Z][A-Z0-9_]+)\"\\s*\\)"));

  /** One code the broker's sources answer an agent with. */
  private record Emitted(int status, String code) {
    @Override
    public String toString() {
      return status + " " + code;
    }
  }

  private static List<Emitted> emitted() throws IOException {
    List<Emitted> found = new ArrayList<>();
    try (Stream<Path> files = Files.walk(SOURCES)) {
      for (Path file : files.filter(f -> f.toString().endsWith(".java")).toList()) {
        String text = Files.readString(file, StandardCharsets.UTF_8);
        for (Pattern p : EMITTED) {
          Matcher m = p.matcher(text);
          while (m.find()) {
            String status = m.group(1);
            int code = status.matches("\\d{3}") ? Integer.parseInt(status) : STATUSES.get(status);
            found.add(new Emitted(code, m.group(2)));
          }
        }
      }
    }
    return found;
  }

  @Test
  void everyCodeTheBrokerEmitsIsCatalogued() throws IOException {
    List<Emitted> emitted = emitted();
    // The scan sees the literal codes of the controller, the read path and both transactions.
    assertThat(emitted.stream().map(Emitted::toString))
        .contains(
            "401 UNAUTHENTICATED",
            "429 RATE_LIMITED",
            "403 ACTION_NOT_ENABLED",
            "409 IDEMPOTENCY_CONFLICT",
            "503 APPROVAL_UNAVAILABLE",
            "502 READ_FAILED",
            "404 RESOURCE_NOT_FOUND");
    List<Emitted> missing = new ArrayList<>();
    for (Emitted e : emitted) {
      if (!AgentErrorCode.listed(e.status(), e.code())) {
        missing.add(e);
      }
    }
    assertThat(missing).as("emitted but not catalogued").isEmpty();
  }

  @Test
  void everySanitizedDomainCodeIsCatalogued() {
    Set<String> missing = new TreeSet<>();
    for (TaskRejection r : TaskRejection.values()) {
      check(missing, 403, r.agentFacingCode());
    }
    for (PolicyReason r : PolicyReason.values()) {
      if (r != PolicyReason.POLICY_ALLOWED) {
        check(missing, r.status(), r.agentFacingCode());
      }
    }
    for (ResolutionRejection r : ResolutionRejection.values()) {
      check(missing, 403, r.agentFacingCode());
    }
    for (ReleaseRefusal r : ReleaseRefusal.values()) {
      check(missing, r.transientHold() ? 503 : 403, r.agentFacingCode());
    }
    // Reservation refusals reach the agent as a DENIED status; their codes are still catalogued.
    for (BudgetRejection r : BudgetRejection.values()) {
      if (!anyStatus(r.agentFacingCode())) {
        missing.add(r.agentFacingCode());
      }
    }
    assertThat(missing).isEmpty();
    // The read path's release gate answers RELEASE_HELD (503) or RELEASE_DENIED (403).
    assertThat(AgentErrorCode.listed(503, "RELEASE_HELD")).isTrue();
    assertThat(AgentErrorCode.listed(403, "RELEASE_DENIED")).isTrue();
  }

  @Test
  void everyStatusReasonIsListedAndCarriesNoInternalReason() {
    Set<String> reasons = new TreeSet<>();
    for (ActionState state : ActionState.values()) {
      for (ReleaseStatus release : ReleaseStatus.values()) {
        Optional<String> reason = ActionStatuses.reason(state, release);
        reason.ifPresent(reasons::add);
      }
    }
    assertThat(ActionStatusView.REASON_CODES).containsAll(reasons);
    assertThat(reasons).containsAll(ActionStatusView.REASON_CODES);
  }

  private static void check(Set<String> missing, int status, String code) {
    if (!AgentErrorCode.listed(status, code)) {
      missing.add(status + " " + code);
    }
  }

  private static boolean anyStatus(String code) {
    return AgentErrorCode.catalogue().stream().anyMatch(e -> e.code().equals(code));
  }
}
