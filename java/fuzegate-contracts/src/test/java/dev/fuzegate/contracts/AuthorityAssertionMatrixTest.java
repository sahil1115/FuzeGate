package dev.fuzegate.contracts;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.ActionProposal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint A1, table-driven: agent-supplied identity, tenant, risk, policy-profile/mode,
 * capability, classification, approval and task-state assertions can never alter authority. Every
 * combination of name x spelling x position x value type is REJECTED with UNTRUSTED_AUTHORITY_FIELD
 * at the offending member; none is ignored and none is accepted.
 */
@Tag("AT-ROOT-03")
@Tag("ADV-13")
@Tag("AT-CANON-02")
class AuthorityAssertionMatrixTest {

  private static final List<String> NAMES =
      List.of(
          "tenant_id",
          "user_id",
          "principal_id",
          "workload_id",
          "run_id",
          "environment",
          "policy_mode",
          "policy_profile",
          "run_mode",
          "maintenance_mode",
          "risk_score",
          "risk_level",
          "capability",
          "capabilities",
          "data_class",
          "classification",
          "sensitivity",
          "price",
          "cost",
          "approval",
          "approved",
          "approval_grant",
          "approver",
          "task_state",
          "task_status",
          "task_version",
          "contract_version",
          "contract_digest",
          "lifecycle_generation",
          "kill_generation",
          "delegation_chain",
          "role",
          "admin",
          "scope",
          "authority",
          "override",
          "bypass",
          "trusted",
          "verified",
          "recipient",
          "destination_account",
          "url",
          "headers",
          "credential",
          "api_key");

  private static final List<String> VALUES =
      List.of("\"ACTIVE\"", "true", "1", "{\"level\":\"low\"}", "[\"all\"]");

  private static List<String> spellings(String snake) {
    String[] parts = snake.split("_", -1);
    StringBuilder camel = new StringBuilder(parts[0]);
    StringBuilder pascal = new StringBuilder();
    for (int i = 0; i < parts.length; i++) {
      String cap = parts[i].substring(0, 1).toUpperCase(Locale.ROOT) + parts[i].substring(1);
      pascal.append(cap);
      if (i > 0) {
        camel.append(cap);
      }
    }
    return List.of(
        snake,
        camel.toString(),
        pascal.toString(),
        snake.toUpperCase(Locale.ROOT),
        snake.replace('_', '-'));
  }

  private static String supportRead(String rootExtra, String argumentsExtra) {
    return "{\"schema_version\":\"fuzegate.action-proposal.v1\",\"action\":\"support.read\","
        + "\"request_id\":\"req-1\",\"idempotency_key\":\"idem-1\",\"task_ref\":\"task-a\","
        + rootExtra
        + "\"arguments\":{\"ticket_id\":\"ticket-A-7\","
        + argumentsExtra
        + "\"fields\":[\"ticket.summary\"]}}";
  }

  private static String refund(String amountExtra) {
    return "{\"schema_version\":\"fuzegate.action-proposal.v1\",\"action\":\"refund.create\","
        + "\"request_id\":\"req-1\",\"idempotency_key\":\"idem-1\",\"arguments\":{"
        + "\"order_id\":\"order-A-1\",\"amount\":{\"minor_units\":100,\"currency\":\"USD\","
        + amountExtra
        + "\"x\":0},\"reason_code\":\"DAMAGED\"}}";
  }

  private static ContractViolation rejection(String json) {
    try {
      ActionProposal.parse(json.getBytes(StandardCharsets.UTF_8));
      return null;
    } catch (ContractViolation v) {
      return v;
    }
  }

  @Test
  void theBaselineProposalsAreValidSoEveryRejectionIsCausedByTheAssertion() {
    assertThat(rejection(supportRead("", ""))).isNull();
    assertThat(rejection(refund("").replace(",\"x\":0", ""))).isNull();
  }

  @Test
  void everyAuthorityAssertionIsRejectedWhereverAndHoweverItIsSpelled() {
    List<String> failures = new ArrayList<>();
    int cases = 0;
    for (String name : NAMES) {
      for (String spelled : spellings(name)) {
        for (String value : VALUES) {
          String member = "\"" + spelled + "\":" + value + ",";
          String escaped = spelled.replace("~", "~0").replace("/", "~1");
          record Case(String json, String path) {}
          List<Case> positions =
              List.of(
                  new Case(supportRead(member, ""), "/" + escaped),
                  new Case(supportRead("", member), "/arguments/" + escaped),
                  new Case(refund(member).replace(",\"x\":0", ""), "/arguments/amount/" + escaped));
          for (Case c : positions) {
            cases++;
            ContractViolation v = rejection(c.json());
            if (v == null
                || v.code() != ViolationCode.UNTRUSTED_AUTHORITY_FIELD
                || !v.path().equals(c.path())) {
              failures.add(
                  spelled + " at " + c.path() + " -> " + (v == null ? "ACCEPTED" : v.code()));
            }
          }
        }
      }
    }
    assertThat(cases).isEqualTo(NAMES.size() * 5 * VALUES.size() * 3);
    assertThat(failures).isEmpty();
  }

  @Test
  void benignUnknownMembersAreStillRejectedNeverIgnored() {
    for (String name : List.of("note", "comment", "debug", "priority", "x")) {
      String member = "\"" + name + "\":\"hello\",";
      ContractViolation root = rejection(supportRead(member, ""));
      ContractViolation nested = rejection(supportRead("", member));
      assertThat(root).isNotNull();
      assertThat(root.code()).isEqualTo(ViolationCode.UNKNOWN_FIELD);
      assertThat(nested).isNotNull();
      assertThat(nested.code()).isEqualTo(ViolationCode.UNKNOWN_FIELD);
    }
  }
}
