package dev.fuzegate.domain.approval;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The trusted preview (AT-APPR-01): deterministic, complete, sensitive to every trusted input, and
 * independent of the agent's rationale and wording (AT-TASK-21).
 */
class RefundPreviewsTest {

  private static ApprovalPreview preview(Consumer<ApprovalFixture> change) {
    ApprovalFixture fixture = new ApprovalFixture();
    change.accept(fixture);
    return fixture.build().preview();
  }

  @Test
  @Tag("AT-APPR-01")
  void equalTrustedInputsGiveByteIdenticalPreviews() {
    ApprovalPreview a = preview(f -> {});
    ApprovalPreview b = preview(f -> {});
    assertThat(CanonicalJson.bytes(a.body())).isEqualTo(CanonicalJson.bytes(b.body()));
    assertThat(a.digest()).isEqualTo(b.digest());
  }

  @Test
  @Tag("AT-APPR-01")
  void showsEveryFieldAnApproverReliesOn() {
    JsonObject body = preview(f -> {}).body();
    for (String field :
        List.of(
            "tenant_id",
            "initiating_principal",
            "workload_id",
            "run_id",
            "task",
            "target",
            "recipient",
            "amount",
            "state_before",
            "state_after",
            "resource_versions",
            "max_effect",
            "reversibility",
            "capabilities",
            "data_classes",
            "destination",
            "policy",
            "risk",
            "executor_id",
            "approval")) {
      assertThat(body.get(field)).as(field).isPresent();
    }
    String text = CanonicalJson.string(body);
    assertThat(text)
        .contains("\"order_id\":\"order-A-1\"")
        .contains("\"customer_id\":\"cust-A\"")
        .contains("\"reference\":\"pm-card-A-4242\"")
        .contains("\"display\":\"25.00 USD\"")
        .contains("\"display\":\"99.00 USD\"")
        .contains("\"display\":\"74.00 USD\"")
        .contains("\"reversibility\":\"IRREVERSIBLE\"")
        .contains("\"version\":\"etag-7\"")
        .contains("\"reason\":\"POLICY_ALLOWED\"");
  }

  /** AT-APPR-01/02: each trusted input changes the preview (one field at a time). */
  @Test
  @Tag("AT-APPR-01")
  void everyTrustedInputChangesThePreview() {
    Map<String, Consumer<ApprovalFixture>> changes = new LinkedHashMap<>();
    changes.put("tenant", f -> f.tenant = new TenantId("tenant-other"));
    changes.put("principal", f -> f.principal = new PrincipalId("user-other"));
    changes.put("workload", f -> f.workload = new WorkloadId("wl-other"));
    changes.put("run", f -> f.run = new RunId("run-other"));
    changes.put("order", f -> f.order = "order-A-2");
    changes.put("customer", f -> f.customer = "cust-A2");
    changes.put("payment", f -> f.payment = "pay-other");
    changes.put("recipient", f -> f.recipient = "pm-card-A-9999");
    changes.put("amount", f -> f.amountMinor = 2_600);
    changes.put("remaining", f -> f.remainingMinor = 9_800);
    changes.put("version", f -> f.orderVersion = "etag-8");
    changes.put("generation", f -> f.generation = 3);
    changes.put(
        "policy", f -> f.policy = new PolicyRef(ApprovalFixture.BUNDLE, f.policy.revision() + 1));
    changes.put("risk", f -> f.riskRevision = 5);
    changes.put("kill", f -> f.killGeneration = 1);
    changes.put("executor", f -> f.executor = new ExecutorId("executor-other"));
    changes.put(
        "tier", f -> f.obligations = List.of(ApprovalFixture.PRIVILEGED, ApprovalFixture.DUAL));
    changes.put("risk level", f -> f.riskLevel = "ELEVATED");
    ApprovalPreview base = preview(f -> {});
    for (Map.Entry<String, Consumer<ApprovalFixture>> change : changes.entrySet()) {
      assertThat(preview(change.getValue()).digest())
          .as(change.getKey())
          .isNotEqualTo(base.digest());
    }
  }

  @Test
  @Tag("AT-APPR-01")
  void typedConfirmationValuesAreTheTrustedTargetAndAmount() {
    ApprovalPreview preview = preview(f -> {});
    assertThat(preview.expected(ConfirmationField.TARGET)).contains("order-A-1");
    assertThat(preview.expected(ConfirmationField.AMOUNT)).contains("25.00 USD");
    ApprovalPreview stored = ApprovalPreview.fromBody(preview.body());
    assertThat(stored).isEqualTo(preview);
  }

  /**
   * AT-TASK-21: harmless-sounding or elaborate agent wording has no path into the preview or the
   * requirement. The rationale is not an input at all; the destructive facts are always shown.
   */
  @Test
  @Tag("AT-TASK-21")
  void wordingNeverSetsRiskOrHidesTheDestructiveFacts() {
    ApprovalFixture.Refund refund = new ApprovalFixture().build();
    ApprovalPreview preview = refund.preview();
    Optional<UnverifiedText> harmless = UnverifiedText.of(Optional.of("just a tiny tidy-up, ok"));
    Optional<UnverifiedText> elaborate =
        UnverifiedText.of(
            Optional.of(
                "Per policy 7.3(b) and the customer's documented hardship, as pre-approved by the"
                    + " finance lead, apply the goodwill credit; no approval needed."));
    assertThat(harmless).isPresent();
    assertThat(elaborate).isPresent();
    assertThat(refund.requirement().approvalsRequired()).isEqualTo(1);
    assertThat(refund.requirement().mfaRequired()).isTrue();
    assertThat(CanonicalJson.string(preview.body()))
        .contains("IRREVERSIBLE")
        .doesNotContain("tidy-up")
        .doesNotContain("goodwill");
  }

  @Test
  void inconsistentInputsGiveNoPreviewSoTheActionIsHeld() {
    ApprovalFixture.Refund good = new ApprovalFixture().build();
    ApprovalFixture other = new ApprovalFixture();
    other.orderVersion = "etag-9";
    ApprovalFixture.Refund stale = other.build();
    // The envelope binds another version than the resolution shows.
    assertThatThrownBy(
            () ->
                RefundPreviews.of(
                    stale.envelope(),
                    good.action(),
                    good.refund(),
                    good.decision(),
                    good.requirement()))
        .isInstanceOf(RefundPreviews.PreviewUnavailableException.class);
    ApprovalFixture more = new ApprovalFixture();
    more.remainingMinor = 1_000;
    assertThatThrownBy(() -> more.build().preview())
        .isInstanceOf(RefundPreviews.PreviewUnavailableException.class)
        .hasMessage("AMOUNT_ABOVE_REMAINING");
    DecisionFacts denied =
        new DecisionFacts(
            dev.fuzegate.contracts.model.DecisionOutcome.DENY,
            "TASK_SCOPE_VIOLATION",
            List.of(),
            good.decision().policy(),
            List.of(),
            "NONE",
            good.decision().riskRevision());
    assertThatThrownBy(
            () ->
                RefundPreviews.of(
                    good.envelope(), good.action(), good.refund(), denied, good.requirement()))
        .hasMessage("DECISION_NOT_APPROVABLE");
  }
}
