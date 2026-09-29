package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ReplyTemplate;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.domain.release.EgressLimits;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Sensitive caps cover typed PII and declassified PAYMENT even with an empty run label. */
@Tag("AT-REL-03")
@Tag("AT-REL-05")
class D1SensitiveEgressIT {
  private ReplyHarness r;

  @AfterEach
  void close() throws Exception {
    if (r != null) r.close();
  }

  private void sensitiveLimit(long bytes) throws Exception {
    EgressLimits l = EgressLimits.PILOT;
    r.egressLimits(
        new EgressLimits(
            l.runBytes(),
            l.runReleases(),
            bytes,
            l.taskBytes(),
            l.recipientBytesHour(),
            l.recipientBytesDay(),
            l.recipientBytes30Days(),
            l.recipientReleasesDay(),
            l.tenantBytesDay(),
            l.tenantBytes30Days()));
  }

  @Test
  void typedPiiConsumesTheSensitiveWindowWithoutFreeTextTaint() throws Exception {
    r = new ReplyHarness("d1_sensitive_pii");
    String run = "run-d1-sensitive-pii";
    String customer = "cust-d1-sensitive-pii";
    String order = r.orders(customer, 1).getFirst();
    String ticket = r.ticket(customer, order, "Hello");
    r.task(run, ticket, List.of(order), customer);
    String name =
        ReplyHarness.field(
            r.read(run, ticket, SupportField.CUSTOMER_DISPLAY_NAME_REF),
            "customer_display_name_ref");
    assertThat(r.label(run)).isEmpty();
    ActionId first =
        r.reply(
                run,
                ticket,
                ReplyTemplate.REQUEST_INFO_V1,
                Map.of("customer_name", name, "question", "First?"),
                null)
            .action()
            .orElseThrow();
    ActionId second =
        r.reply(
                run,
                ticket,
                ReplyTemplate.REQUEST_INFO_V1,
                Map.of("customer_name", name, "question", "Second?"),
                null)
            .action()
            .orElseThrow();
    assertThat(r.confirmAsInitiator(first, ticket).statusCode()).isEqualTo(200);
    assertThat(r.confirmAsInitiator(second, ticket).statusCode()).isEqualTo(200);
    r.executor.dispatchDown = true;
    r.advance(first);
    r.advance(second);
    assertThat(r.state(first)).isEqualTo("INTENT_COMMITTED");
    assertThat(r.state(second)).isEqualTo("INTENT_COMMITTED");
    r.executor.dispatchDown = false;
    r.advance(first);
    var admitted =
        r.t
            .h
            .world
            .query(
                "select bytes, sensitive from fuzegate.egress_releases where action_id = ?",
                first.value())
            .getFirst();
    assertThat(admitted).containsEntry("sensitive", true);
    sensitiveLimit(((Number) admitted.get("bytes")).longValue());
    r.advance(second);
    assertThat(r.executor.last.get()).isInstanceOf(DispatchResult.Refused.class);
    assertThat(((DispatchResult.Refused) r.executor.last.get()).reason())
        .isEqualTo(DispatchRefusal.EGRESS_LIMIT_EXCEEDED);
    assertThat(r.delivered(ticket)).hasSize(1);
    assertThat(r.sinkRequests(ticket)).isEqualTo(1);
  }

  @Test
  void declassifiedPaymentStillConsumesSensitiveBytes() throws Exception {
    r = new ReplyHarness("d1_sensitive_payment");
    String run = "run-d1-sensitive-payment";
    String customer = "cust-d1-sensitive-payment";
    String order = r.orders(customer, 1).getFirst();
    String ticket = r.ticket(customer, order, "Hello");
    r.task(run, ticket, List.of(order), customer);
    String name =
        ReplyHarness.field(
            r.read(run, ticket, SupportField.CUSTOMER_DISPLAY_NAME_REF),
            "customer_display_name_ref");
    String payment =
        ReplyHarness.field(
            r.readOrder(run, order, SupportField.ORDER_PAYMENT_INSTRUMENT_REF),
            "payment_instrument_ref");
    assertThat(r.declassify(payment).statusCode()).isEqualTo(200);
    assertThat(r.label(run)).isEmpty();
    ActionId action =
        r.reply(
                run,
                ticket,
                ReplyTemplate.REFUND_CONFIRMATION_V1,
                Map.of("customer_name", name, "order_id", order, "payment_method", payment),
                null)
            .action()
            .orElseThrow();
    assertThat(r.approve(action, ticket).statusCode()).isEqualTo(200);
    r.executor.dispatchDown = true;
    r.advance(action);
    assertThat(r.state(action)).isEqualTo("INTENT_COMMITTED");
    sensitiveLimit(0);
    r.executor.dispatchDown = false;
    r.advance(action);
    assertThat(r.executor.last.get()).isInstanceOf(DispatchResult.Refused.class);
    assertThat(((DispatchResult.Refused) r.executor.last.get()).reason())
        .isEqualTo(DispatchRefusal.EGRESS_LIMIT_EXCEEDED);
    assertThat(r.sinkRequests(ticket)).isZero();
    assertThat(r.delivered(ticket)).isEmpty();
  }
}
