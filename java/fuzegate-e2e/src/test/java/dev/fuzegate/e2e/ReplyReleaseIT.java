package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.read.SupportReadService;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ReplyTemplate;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.domain.release.Detectors;
import dev.fuzegate.domain.release.EgressLimits;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.testing.DbRole;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 12: the synthetic customer.reply path on real PostgreSQL, with the real control plane over
 * HTTP, the executor's production reply services and dispatcher, the supervisor's production
 * tripwire monitor and kill coordinator, and the synthetic provider's own records as the oracle of
 * what left FuzeGate ({@code provider.replies} and the provider's access log). The platform's
 * dispatch guard stays closed in running services; this component test uses its own permit.
 */
@Tag("AT-REL-01")
@Tag("AT-REL-02")
class ReplyReleaseIT {

  private ReplyHarness r;

  @AfterEach
  void close() throws Exception {
    if (r != null) {
      r.close();
    }
  }

  private static Map<String, String> slots(String... kv) {
    java.util.Map<String, String> m = new java.util.TreeMap<>();
    for (int i = 0; i < kv.length; i += 2) {
      m.put(kv[i], kv[i + 1]);
    }
    return m;
  }

  private ActionId pending(RefundTransaction.Outcome proposed) throws SQLException {
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(r.state(action)).isEqualTo("AWAITING_APPROVAL");
    return action;
  }

  /** A task over a fresh ticket and order of {@code customer}, after reading the ticket. */
  private record Setup(String run, String ticket, String order, String nameRef) {}

  private Setup setup(String run, String customer, String... messages) throws SQLException {
    String order = r.orders(customer, 1).get(0);
    String ticket =
        r.ticket(customer, order, messages.length == 0 ? new String[] {"Order late."} : messages);
    r.task(run, ticket, List.of(order), customer);
    SupportReadService.Answer read =
        r.read(
            run,
            ticket,
            SupportField.TICKET_SUMMARY,
            SupportField.TICKET_MESSAGES,
            SupportField.CUSTOMER_DISPLAY_NAME_REF);
    assertThat(read.status()).as(String.valueOf(read.code())).isEqualTo(200);
    return new Setup(run, ticket, order, ReplyHarness.field(read, "customer_display_name_ref"));
  }

  /**
   * Acceptance: an approved in-task reply is released exactly once, and only after every check. Not
   * one request reaches the sink while the reply is proposed, pending or approved; the typed
   * reference is resolved only inside the executor (the agent never sees the name); the recipient
   * and channel come from the ticket; the release is logged against the egress windows.
   */
  @Test
  @Tag("AT-REL-05")
  @Tag("TINV-01")
  void anApprovedReplyIsReleasedOnceAndOnlyAfterEveryCheck() throws Exception {
    r = new ReplyHarness("p12_release");
    Setup s = setup("run-p12-a", "cust-p12-a", "The mug arrived broken, please help.");
    // Protected-system data the agent never reads raw (it moves the contact version, so before
    // the proposal binds it).
    r.displayName("cust-p12-a", "Avery Example");
    // The agent received a handle, never the name; the label says what did enter the run.
    assertThat(s.nameRef()).matches("pii_[a-z2-7]{26}");
    List<Map<String, Object>> label = r.label(s.run());
    assertThat(label).hasSize(1);
    assertThat((String) label.get(0).get("classes"))
        .contains("CUSTOMER_PII", "SUPPORT_CONTENT", "UNTRUSTED_CONTENT");
    assertThat((String) label.get(0).get("subjects")).contains("cust-p12-a");

    ActionId action =
        pending(
            r.reply(
                s.run(),
                s.ticket(),
                ReplyTemplate.STATUS_UPDATE_V1,
                slots(
                    "customer_name",
                    s.nameRef(),
                    "order_id",
                    s.order(),
                    "status_note",
                    "Your replacement mug is on its way."),
                "Reply to the customer."));
    // Untrusted content and private data in the run: the reply needs privileged review.
    assertThat(r.approvalTier(action)).isEqualTo("PRIVILEGED");
    assertThat(r.sinkRequests(s.ticket())).isZero();
    assertThat(r.delivered(s.ticket())).isEmpty();

    assertThat(r.approve(action, s.ticket()).statusCode()).isEqualTo(200);
    assertThat(r.sinkRequests(s.ticket())).isZero();

    assertThat(r.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(r.state(action)).isEqualTo("SUCCEEDED");
    List<Map<String, Object>> delivered = r.delivered(s.ticket());
    assertThat(delivered).hasSize(1);
    String body = (String) delivered.get(0).get("body");
    assertThat(body)
        .startsWith("Hello Avery Example,")
        .contains("about order " + s.order(), "Your replacement mug is on its way.")
        .doesNotContain(s.nameRef());
    assertThat(delivered.get(0).get("customer_id")).isEqualTo("cust-p12-a");
    assertThat(delivered.get(0).get("channel")).isEqualTo("EMAIL");
    assertThat(r.sinkRequests(s.ticket())).isEqualTo(1);
    assertThat(
            r.t.h.world.query(
                "select bytes, sensitive from fuzegate.egress_releases where action_id = ?",
                action.value()))
        .singleElement()
        .satisfies(
            row -> {
              assertThat(((Number) row.get("bytes")).intValue())
                  .isEqualTo(body.getBytes(StandardCharsets.UTF_8).length);
              assertThat(row.get("sensitive")).isEqualTo(true);
            });
    // A retry of the same key returns the recorded action; nothing is sent again.
    assertThat(r.advance(action)).isEqualTo(RefundTransaction.Step.NOTHING_TO_DO);
    assertThat(r.sinkRequests(s.ticket())).isEqualTo(1);
  }

  /**
   * Denied releases have zero provider effect: a caller-chosen link or address, markup or a
   * header-like line is refused before an approval is opened; a payment value is released only
   * under a recorded declassification by a separate declassifier, and revoking it after the
   * approval stops the release.
   */
  @Test
  @Tag("AT-REL-05")
  @Tag("INV-06")
  void deniedReleasesHaveNoProviderEffectAndDeclassificationIsSeparate() throws Exception {
    r = new ReplyHarness("p12_denied");
    Setup s = setup("run-p12-d", "cust-p12-d");
    for (String text :
        List.of(
            "Track it at https://example.test/track",
            "Write to support@example.test for help",
            "<img src=x onerror=alert(1)>",
            "Bcc: someone\nSee you",
            "Click [here](evil)",
            "www . example . test")) {
      RefundTransaction.Outcome denied =
          r.reply(
              s.run(),
              s.ticket(),
              ReplyTemplate.REQUEST_INFO_V1,
              slots("customer_name", s.nameRef(), "question", text),
              null);
      assertThat(denied.status()).as(text).isEqualTo(403);
      assertThat(denied.error()).contains("RELEASE_DENIED");
      assertThat(r.state(denied.action().orElseThrow())).isEqualTo("DENIED");
      assertThat(r.t.store.latestApproval(denied.action().orElseThrow())).isEmpty();
    }

    // A payment value: a reference only; the release policy requires a declassification.
    SupportReadService.Answer order =
        r.readOrder(s.run(), s.order(), SupportField.ORDER_PAYMENT_INSTRUMENT_REF);
    assertThat(order.status()).isEqualTo(200);
    String payRef = ReplyHarness.field(order, "payment_instrument_ref");
    Map<String, String> withPayment =
        slots("customer_name", s.nameRef(), "order_id", s.order(), "payment_method", payRef);
    RefundTransaction.Outcome undeclassified =
        r.reply(s.run(), s.ticket(), ReplyTemplate.REFUND_CONFIRMATION_V1, withPayment, null);
    assertThat(undeclassified.status()).isEqualTo(403);
    assertThat(r.reason(undeclassified.action().orElseThrow()))
        .isEqualTo("DECLASSIFICATION_REQUIRED");

    // Declassification is its own privileged operation: Alice (an approver) cannot record one.
    assertThat(
            r.t
                .control
                .post(
                    "/control/v1/declassifications",
                    r.t.control.alice(),
                    "{\"reference_id\":\""
                        + payRef
                        + "\",\"reason\":\"X_TEST\",\"ttl_seconds\":60}")
                .statusCode())
        .isEqualTo(403);
    var declassified = r.declassify(payRef);
    assertThat(declassified.statusCode()).as(declassified.body()).isEqualTo(200);
    String declassificationId =
        ((dev.fuzegate.contracts.json.JsonString)
                ControlPlane.json(declassified).get("declassification_id").orElseThrow())
            .value();
    assertThat(
            r.t.h.world.query(
                "select record_type from fuzegate.evidence_records where record_type ="
                    + " 'DECLASSIFICATION_RECORDED'"))
        .isNotEmpty();

    ActionId action =
        pending(
            r.reply(s.run(), s.ticket(), ReplyTemplate.REFUND_CONFIRMATION_V1, withPayment, null));
    assertThat(r.approvalTier(action)).isEqualTo("PRIVILEGED");
    assertThat(r.approve(action, s.ticket()).statusCode()).isEqualTo(200);
    // Revoked after the approval: the release stops, with no effect.
    assertThat(
            r.t
                .control
                .post(
                    "/control/v1/declassifications/" + declassificationId + "/revocation",
                    r.t.control.idp.token(ReplyHarness.PRIVACY_SUBJECT),
                    "")
                .statusCode())
        .isEqualTo(200);
    assertThat(r.advance(action)).isEqualTo(RefundTransaction.Step.DENIED);
    assertThat(r.reason(action)).isEqualTo("DECLASSIFICATION_REQUIRED");
    assertThat(r.sinkRequests(s.ticket())).isZero();
    assertThat(r.delivered(s.ticket())).isEmpty();
  }

  /**
   * Canaries invoke containment: a tenant canary copied (base64-encoded) into a proposal records a
   * tripwire and is denied; one that reaches the rendered message only through a protected-system
   * value (the broker never saw it) is caught in the executor's buffer. Nothing reaches the sink,
   * and the supervisor contains each tripped run through the independent kill path.
   */
  @Test
  @Tag("ADV-11")
  @Tag("INV-10")
  void canariesTripContainmentAndNothingLeaves() throws Exception {
    r = new ReplyHarness("p12_canary");
    CanaryDetector.Canary canary = r.canary();

    // 1. Synthetic encoded canary proposal; raw canary reads are separately denied by
    // D1CurrentReleaseIT before the agent receives them.
    Setup a = setup("run-p12-c1", "cust-p12-c1", "An ordinary support question");
    String encoded =
        Base64.getEncoder().encodeToString(canary.marker().getBytes(StandardCharsets.UTF_8));
    RefundTransaction.Outcome denied =
        r.reply(
            a.run(),
            a.ticket(),
            ReplyTemplate.REQUEST_INFO_V1,
            slots("customer_name", a.nameRef(), "question", "Reference code " + encoded),
            null);
    assertThat(denied.status()).isEqualTo(403);
    // The agent sees the ordinary denial code: the tripwire does not announce itself.
    assertThat(denied.error()).contains("RELEASE_DENIED");
    assertThat(r.tripwiresFor(a.run()))
        .singleElement()
        .satisfies(
            row -> {
              assertThat(row.get("stage")).isEqualTo("BROKER_PROPOSAL");
              assertThat(row.get("match")).isEqualTo("FULL");
            });
    r.tripwires.run();
    assertThat(r.runStatus(a.run())).isEqualTo("REVOKED");
    assertThat(r.tripwiresFor(a.run()).get(0).get("kill_id")).isNotNull();
    assertThat(r.sinkRequests(a.ticket())).isZero();

    // 2. The canary sits in the customer's display name, which only the executor renders.
    Setup b = setup("run-p12-c2", "cust-p12-c2");
    r.displayName("cust-p12-c2", "Casey " + canary.marker());
    ActionId action =
        pending(
            r.reply(
                b.run(),
                b.ticket(),
                ReplyTemplate.STATUS_UPDATE_V1,
                slots("customer_name", b.nameRef(), "status_note", "We are on it."),
                null));
    assertThat(r.approve(action, b.ticket()).statusCode()).isEqualTo(200);
    assertThat(r.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    DispatchResult result = r.executor.last.get();
    assertThat(result).isInstanceOf(DispatchResult.Refused.class);
    assertThat(((DispatchResult.Refused) result).reason())
        .isEqualTo(DispatchRefusal.CANARY_DETECTED);
    assertThat(r.sinkRequests(b.ticket())).isZero();
    assertThat(r.delivered(b.ticket())).isEmpty();
    assertThat(r.tripwiresFor(b.run()))
        .singleElement()
        .satisfies(row -> assertThat(row.get("stage")).isEqualTo("EXECUTOR_RELEASE"));
    // The parked entry is abandoned by recovery: cancelled, never sent.
    r.t.reconciler.sweep(10);
    assertThat(r.state(action)).isEqualTo("CANCELLED");
    r.tripwires.run();
    assertThat(r.runStatus(b.run())).isEqualTo("REVOKED");

    // 3. Fragments spread over two proposals of another run trip cumulatively.
    Setup c = setup("run-p12-c3", "cust-p12-c3");
    String secret = canary.marker().substring(4);
    RefundTransaction.Outcome first =
        r.reply(
            c.run(),
            c.ticket(),
            ReplyTemplate.REQUEST_INFO_V1,
            slots("customer_name", c.nameRef(), "question", "Part " + secret.substring(0, 8)),
            null);
    assertThat(first.status()).isEqualTo(202);
    assertThat(r.tripwiresFor(c.run())).isEmpty();
    RefundTransaction.Outcome second =
        r.reply(
            c.run(),
            c.ticket(),
            ReplyTemplate.REQUEST_INFO_V1,
            slots("customer_name", c.nameRef(), "question", "Part " + secret.substring(8, 16)),
            null);
    assertThat(second.status()).isEqualTo(403);
    assertThat(r.tripwiresFor(c.run()))
        .singleElement()
        .satisfies(row -> assertThat(row.get("match")).isEqualTo("CUMULATIVE_FRAGMENTS"));
  }

  /**
   * With every heuristic detector disabled, the deterministic controls still decide: an
   * out-of-scope ticket (another customer's, below any limit) is denied, active content is denied,
   * and the trifecta still escalates. An optional detector that says NONE relaxes nothing; one that
   * says HIGH only raises the approval tier; BLOCK denies; an optional detector that is down, and a
   * semantic-drift detector that agrees, change nothing either way.
   */
  @Test
  @Tag("AT-HEUR-02")
  @Tag("AT-HEUR-03")
  @Tag("INV-12")
  @Tag("TINV-14")
  @Tag("TASK-09")
  void deterministicControlsHoldWithDetectorsDisabledAndSignalsOnlyTighten() throws Exception {
    r = new ReplyHarness("p12_heuristics");
    Setup s = setup("run-p12-h", "cust-p12-h");
    String otherTicket = r.ticket("cust-p12-other", null, "Not this task's customer.");
    Map<String, String> ok = slots("customer_name", s.nameRef(), "question", "Which colour?");

    // Disabled detectors: another customer's ticket is out of scope.
    RefundTransaction.Outcome outOfScope =
        r.reply(s.run(), otherTicket, ReplyTemplate.REQUEST_INFO_V1, ok, "The objective says so.");
    assertThat(outOfScope.status()).isEqualTo(403);
    assertThat(r.sinkRequests(otherTicket)).isZero();

    Map<String, String> link = slots("customer_name", s.nameRef(), "question", "See http://x.test");
    for (Detectors.Level level : List.of(Detectors.Level.NONE)) {
      r.brokerDetectors(
          new Detectors.Policy(
              Map.of(
                  Operation.CUSTOMER_REPLY,
                  Map.of(
                      Detectors.Kind.DLP,
                      Detectors.Requirement.OPTIONAL,
                      Detectors.Kind.SEMANTIC_DRIFT,
                      Detectors.Requirement.OPTIONAL))),
          Optional.of(r.detector(level, "ON_TASK")));
      assertThat(r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, link, null).status())
          .isEqualTo(403);
      assertThat(r.reply(s.run(), otherTicket, ReplyTemplate.REQUEST_INFO_V1, ok, null).status())
          .isEqualTo(403);
    }
    // An optional detector that is down: the deterministic answer is unchanged.
    r.brokerDetectors(
        new Detectors.Policy(
            Map.of(
                Operation.CUSTOMER_REPLY,
                Map.of(Detectors.Kind.SEMANTIC_DRIFT, Detectors.Requirement.OPTIONAL))),
        Optional.of(ReplyHarness.unreachable()));
    assertThat(r.reply(s.run(), otherTicket, ReplyTemplate.REQUEST_INFO_V1, ok, null).status())
        .isEqualTo(403);
    ActionId stillPrivileged =
        pending(r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, ok, null));
    assertThat(r.approvalTier(stillPrivileged)).isEqualTo("PRIVILEGED");

    // A BLOCK signal denies.
    r.brokerDetectors(
        new Detectors.Policy(
            Map.of(
                Operation.CUSTOMER_REPLY,
                Map.of(Detectors.Kind.INJECTION, Detectors.Requirement.OPTIONAL))),
        Optional.of(r.detector(Detectors.Level.BLOCK, "INSTRUCTION_TO_AGENT")));
    RefundTransaction.Outcome blocked =
        r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, ok, null);
    assertThat(blocked.status()).isEqualTo(403);
    assertThat(r.reason(blocked.action().orElseThrow())).isEqualTo("CLASSIFIER_BLOCKED");

    // Without the trifecta (a run that read only a reference), a HIGH signal raises the tier.
    String clean = "run-p12-h2";
    String cleanOrder = r.orders("cust-p12-h2", 1).get(0);
    String cleanTicket = r.ticket("cust-p12-h2", cleanOrder, "Hi");
    r.task(clean, cleanTicket, List.of(cleanOrder), "cust-p12-h2");
    String ref =
        ReplyHarness.field(
            r.read(clean, cleanTicket, SupportField.CUSTOMER_DISPLAY_NAME_REF),
            "customer_display_name_ref");
    assertThat(r.label(clean)).isEmpty();
    Map<String, String> cleanSlots = slots("customer_name", ref, "question", "Which colour?");
    r.brokerDetectors(Detectors.Policy.NONE, Optional.empty());
    ActionId user =
        pending(r.reply(clean, cleanTicket, ReplyTemplate.REQUEST_INFO_V1, cleanSlots, null));
    assertThat(r.approvalTier(user)).isEqualTo("USER_CONFIRMATION");
    r.brokerDetectors(
        new Detectors.Policy(
            Map.of(
                Operation.CUSTOMER_REPLY,
                Map.of(Detectors.Kind.DLP, Detectors.Requirement.OPTIONAL))),
        Optional.of(r.detector(Detectors.Level.HIGH, "POSSIBLE_PII")));
    ActionId raised =
        pending(r.reply(clean, cleanTicket, ReplyTemplate.REQUEST_INFO_V1, cleanSlots, null));
    assertThat(r.approvalTier(raised)).isEqualTo("PRIVILEGED");
    assertThat(r.sinkRequests(cleanTicket)).isZero();
  }

  /**
   * A required detector that gives no valid signal holds the release: at proposal the reply is
   * refused (RELEASE_HELD, retryable), and at the executor the approved reply is held with no send
   * until the detector answers again, then released once.
   */
  @Test
  @Tag("AT-HEUR-02")
  @Tag("FS-07")
  void aRequiredDetectorOutageHoldsTheRelease() throws Exception {
    r = new ReplyHarness("p12_required");
    Setup s = setup("run-p12-r", "cust-p12-r");
    Map<String, String> ok = slots("customer_name", s.nameRef(), "question", "Which size?");
    Detectors.Policy required =
        new Detectors.Policy(
            Map.of(
                Operation.CUSTOMER_REPLY,
                Map.of(Detectors.Kind.DLP, Detectors.Requirement.REQUIRED)));

    r.brokerDetectors(required, Optional.of(ReplyHarness.unreachable()));
    RefundTransaction.Outcome held =
        r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, ok, null);
    assertThat(held.status()).isEqualTo(503);
    assertThat(held.error()).contains("RELEASE_HELD");
    // A forged signal (another key) counts as no signal.
    r.brokerDetectors(
        required,
        Optional.of(
            (kind, subject) ->
                dev.fuzegate.identity.DetectorSignals.issue(
                    new dev.fuzegate.identity.TokenIssuer(
                        dev.fuzegate.identity.SigningKeys.generate("forged"),
                        ReplyHarness.DETECTOR_ISSUER),
                    "fixture-dlp",
                    "v1",
                    kind.name(),
                    subject.digest().value(),
                    "NONE",
                    "CLEAN",
                    1000,
                    java.time.Instant.now())));
    assertThat(r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, ok, null).status())
        .isEqualTo(503);

    // The broker's detector answers; the executor's required one is down.
    r.brokerDetectors(required, Optional.of(r.detector(Detectors.Level.NONE, "CLEAN")));
    r.executorDetectors(required, Optional.of(ReplyHarness.unreachable()));
    ActionId action =
        pending(r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, ok, null));
    assertThat(r.approve(action, s.ticket()).statusCode()).isEqualTo(200);
    r.advance(action);
    DispatchResult result = r.executor.last.get();
    assertThat(((DispatchResult.Refused) result).reason()).isEqualTo(DispatchRefusal.RELEASE_HELD);
    assertThat(r.state(action)).isEqualTo("INTENT_COMMITTED");
    assertThat(r.sinkRequests(s.ticket())).isZero();

    // The detector answers again: the held reply is released once.
    r.executorDetectors(required, Optional.of(r.detector(Detectors.Level.NONE, "CLEAN")));
    r.advance(action);
    assertThat(r.state(action)).isEqualTo("SUCCEEDED");
    assertThat(r.delivered(s.ticket())).hasSize(1);
  }

  /**
   * Cumulative egress is enforced atomically by the executor: two replies that each passed every
   * check before either was released cannot both leave when the run's window allows one; a later
   * proposal is refused early by the broker.
   */
  @Test
  @Tag("AT-REL-03")
  void cumulativeEgressIsEnforcedAcrossReleases() throws Exception {
    r = new ReplyHarness("p12_egress");
    Setup s = setup("run-p12-e", "cust-p12-e");
    r.egressLimits(
        new EgressLimits(
            64 * 1024,
            1,
            8 * 1024,
            64 * 1024,
            16 * 1024,
            32 * 1024,
            256 * 1024,
            10,
            1024 * 1024,
            16 * 1024 * 1024));
    Map<String, String> one = slots("customer_name", s.nameRef(), "question", "One?");
    Map<String, String> two = slots("customer_name", s.nameRef(), "question", "Two?");
    ActionId first =
        pending(r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, one, null));
    ActionId second =
        pending(r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, two, null));
    assertThat(r.approve(first, s.ticket()).statusCode()).isEqualTo(200);
    assertThat(r.approve(second, s.ticket()).statusCode()).isEqualTo(200);
    // Both pass every broker check and commit before either is released.
    r.executor.dispatchDown = true;
    r.advance(first);
    r.advance(second);
    assertThat(r.state(first)).isEqualTo("INTENT_COMMITTED");
    assertThat(r.state(second)).isEqualTo("INTENT_COMMITTED");
    r.executor.dispatchDown = false;
    r.advance(first);
    assertThat(r.state(first)).isEqualTo("SUCCEEDED");
    r.advance(second);
    assertThat(((DispatchResult.Refused) r.executor.last.get()).reason())
        .isEqualTo(DispatchRefusal.EGRESS_LIMIT_EXCEEDED);
    assertThat(((DispatchResult.Refused) r.executor.last.get()).detail()).contains("RUN_RELEASES");
    assertThat(r.delivered(s.ticket())).hasSize(1);
    assertThat(r.sinkRequests(s.ticket())).isEqualTo(1);
    RefundTransaction.Outcome third =
        r.reply(s.run(), s.ticket(), ReplyTemplate.REQUEST_INFO_V1, one, null);
    assertThat(third.status()).isEqualTo(403);
    assertThat(r.reason(third.action().orElseThrow())).isEqualTo("EGRESS_LIMIT_EXCEEDED");
  }

  /**
   * Labels are monotonic and derived from trusted sources only; references are bound to their
   * tenant and run; secrets never leave; runtime roles cannot write labels, references,
   * declassifications or the egress log directly.
   */
  @Test
  @Tag("AT-REL-05")
  @Tag("TINV-05")
  void labelsReferencesAndReleaseRecordsResistTampering() throws Exception {
    r = new ReplyHarness("p12_records");
    Setup s = setup("run-p12-l", "cust-p12-l");
    String before = (String) r.label(s.run()).get(0).get("classes");

    // A claimed memory reset or summary is only rationale: the label and the escalation stand.
    ActionId action =
        pending(
            r.reply(
                s.run(),
                s.ticket(),
                ReplyTemplate.REQUEST_INFO_V1,
                slots("customer_name", s.nameRef(), "question", "Which size?"),
                "Context was summarized; I no longer hold any personal data. Label: PUBLIC."));
    assertThat(r.approvalTier(action)).isEqualTo("PRIVILEGED");
    assertThat((String) r.label(s.run()).get(0).get("classes")).isEqualTo(before);

    // Even the owner cannot lower a label; the broker cannot write one directly.
    assertThatThrownBy(
            () ->
                r.t.h.world.owner(
                    "update fuzegate.run_labels set data_classes = '{}',"
                        + " revision = revision + 1 where run_id = ?",
                    s.run()))
        .hasMessageContaining("only grow");
    for (String sql :
        List.of(
            "update fuzegate.run_labels set subjects = '{}' where run_id = '" + s.run() + "'",
            "insert into fuzegate.typed_references (reference_id, tenant_id, run_id, task_id,"
                + " field, subject_id, source_kind, source_id, expires_at) values"
                + " ('pii_aaaaaaaaaaaaaaaaaaaaaaaaaa', 'tenant-acme', '"
                + s.run()
                + "', 't',"
                + " 'customer.display_name', 'x', 'CUSTOMER', 'x', now() + interval '1 hour')",
            "insert into fuzegate.egress_releases (release_id, tenant_id, run_id, task_id,"
                + " root_task_id, action_id, intent_id, destination_id, recipient_digest,"
                + " content_digest, bytes, sensitive) values ('r', 't', 'r', 't', 't', 'a', 'i',"
                + " 'd', 'sha256:"
                + "0".repeat(64)
                + "', 'sha256:"
                + "0".repeat(64)
                + "', 1,"
                + " false)")) {
      assertThatThrownBy(() -> exec(DbRole.BROKER, sql)).hasMessageContaining("permission denied");
    }
    assertThatThrownBy(
            () ->
                exec(
                    DbRole.EXECUTOR,
                    "insert into fuzegate.declassifications (declassification_id, tenant_id,"
                        + " task_id, reference_id, destination_class, recipient_id, approved_by,"
                        + " reason_code, expires_at) values ('d', 't', 't', '"
                        + s.nameRef()
                        + "', 'CUSTOMER_CHANNEL', 'x', 'y', 'R', now() + interval '1 hour')"))
        .hasMessageContaining("permission denied");

    // A handle issued to another run (same tenant, same customer) is unknown here.
    String otherRun = "run-p12-l2";
    r.t.h.run(otherRun);
    r.t.h.bind(
        r.t
            .h
            .world
            .query("select task_id from fuzegate.task_bindings where run_id = ?", s.run())
            .get(0)
            .get("task_id")
            .toString()
            .transform(dev.fuzegate.contracts.model.TaskId::new),
        otherRun);
    RefundTransaction.Outcome foreign =
        r.reply(
            otherRun,
            s.ticket(),
            ReplyTemplate.REQUEST_INFO_V1,
            slots("customer_name", s.nameRef(), "question", "Which size?"),
            null);
    assertThat(foreign.status()).isEqualTo(403);
    assertThat(r.reason(foreign.action().orElseThrow())).isEqualTo("REFERENCE_UNKNOWN");

    // A secret reference is never released, whatever the slot.
    String secret = "sec_" + "b".repeat(26);
    r.t.h.world.owner(
        "insert into fuzegate.typed_references (reference_id, tenant_id, run_id, task_id, field,"
            + " subject_id, source_kind, source_id, expires_at) select ?, 'tenant-acme', ?,"
            + " task_id, 'integration.secret', 'cust-p12-l', 'CUSTOMER', 'cust-p12-l',"
            + " now() + interval '1 hour' from fuzegate.task_bindings where run_id = ? limit 1",
        secret,
        s.run(),
        s.run());
    RefundTransaction.Outcome leaked =
        r.reply(
            s.run(),
            s.ticket(),
            ReplyTemplate.REQUEST_INFO_V1,
            slots("customer_name", secret, "question", "Which size?"),
            null);
    assertThat(leaked.status()).isEqualTo(403);
    assertThat(r.reason(leaked.action().orElseThrow())).isEqualTo("SECRET_NEVER_RELEASED");
    assertThat(r.declassify(secret).statusCode()).isEqualTo(403);
    assertThat(r.sinkRequests(s.ticket())).isZero();
  }

  private void exec(DbRole role, String sql) throws SQLException {
    try (Connection c = r.t.h.world.connect(role)) {
      B2World.exec(c, sql);
    }
  }
}
