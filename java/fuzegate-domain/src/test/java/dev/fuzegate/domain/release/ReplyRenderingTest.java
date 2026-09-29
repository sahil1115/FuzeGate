package dev.fuzegate.domain.release;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.model.ReplyTemplate;
import dev.fuzegate.contracts.model.ResourceId;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Phase 12: registered templates, typed slots, inert content and the buffered rendering. */
@Tag("AT-REL-01")
@Tag("AT-REL-04")
class ReplyRenderingTest {

  private static final String REF = "pii_" + "a".repeat(26);

  private static CustomerReplyArguments args(ReplyTemplate template, String... kv) {
    Map<String, String> slots = new TreeMap<>();
    for (int i = 0; i < kv.length; i += 2) {
      slots.put(kv[i], kv[i + 1]);
    }
    return new CustomerReplyArguments(new ResourceId("ticket-1"), template, slots);
  }

  private static ReplyTemplates.Bound bound(CustomerReplyArguments a) {
    ReplyTemplates.Result r = ReplyTemplates.bind(a);
    assertThat(r).as(String.valueOf(r)).isInstanceOf(ReplyTemplates.BoundOk.class);
    return ((ReplyTemplates.BoundOk) r).bound();
  }

  private static ReleaseRefusal refused(CustomerReplyArguments a) {
    ReplyTemplates.Result r = ReplyTemplates.bind(a);
    assertThat(r).isInstanceOf(ReplyTemplates.Refused.class);
    return ((ReplyTemplates.Refused) r).reason();
  }

  @Test
  void aBoundReplyRendersFixedTextAroundTypedValues() {
    ReplyTemplates.Bound b =
        bound(
            args(
                ReplyTemplate.STATUS_UPDATE_V1,
                "customer_name",
                REF,
                "order_id",
                "order-A-1",
                "status_note",
                "Your replacement ships today."));
    ReplyRenderer.Result r = ReplyRenderer.render(b, Map.of("customer_name", "Alice Example"));
    assertThat(r).isInstanceOf(ReplyRenderer.Ok.class);
    String text = ((ReplyRenderer.Ok) r).rendered().text();
    assertThat(text)
        .isEqualTo(
            "Hello Alice Example,\n\nThis is an update on your support request about order"
                + " order-A-1.\n\nYour replacement ships today.\n\nKind regards,\nCustomer"
                + " Support\n");
    assertThat(((ReplyRenderer.Ok) r).rendered().toString()).doesNotContain("Alice");
  }

  @Test
  void slotsAreDeclaredTypedAndRequired() {
    assertThat(
            refused(
                args(
                    ReplyTemplate.REQUEST_INFO_V1,
                    "customer_name",
                    REF,
                    "question",
                    "Q",
                    "recipient",
                    "someone")))
        .isEqualTo(ReleaseRefusal.SLOT_UNKNOWN);
    assertThat(refused(args(ReplyTemplate.REQUEST_INFO_V1, "customer_name", REF)))
        .isEqualTo(ReleaseRefusal.SLOT_MISSING);
    assertThat(
            refused(args(ReplyTemplate.REQUEST_INFO_V1, "customer_name", "Alice", "question", "Q")))
        .isEqualTo(ReleaseRefusal.SLOT_INVALID);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "See https://example.test",
        "hxxp but also ftp://x",
        "mailto:someone",
        "javascript:alert(1)",
        "visit www.example.test",
        "evil.example.test is great",
        "go to 203.0.113.9 now",
        "write to a@b",
        "<script>alert(1)</script>",
        "&#60;b&#62;",
        "![pixel](x)",
        "[click](here)",
        "Bcc: attacker",
        "ok\nSubject: new",
        "X-Mailer: agent"
      })
  void activeContentAddressesMarkupAndHeadersAreRefused(String text) {
    assertThat(ContentRules.check(text)).as(text).isPresent();
    assertThat(refused(args(ReplyTemplate.REQUEST_INFO_V1, "customer_name", REF, "question", text)))
        .isIn(
            ReleaseRefusal.ACTIVE_CONTENT,
            ReleaseRefusal.ADDRESS_IN_CONTENT,
            ReleaseRefusal.MARKUP_IN_CONTENT,
            ReleaseRefusal.HEADER_IN_CONTENT);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "Your refund of 45.00 USD is on its way.",
        "Could you send a photo of the damage, e.g. of the box?",
        "Thanks! Order order-A-1 ships on Monday: 3 items.",
        "Ünïcödé text is fine."
      })
  void ordinaryPlainTextIsReleasable(String text) {
    assertThat(ContentRules.check(text)).as(text).isEmpty();
  }

  @Test
  void capsAreEnforcedOnSlotsAndOnTheWholeMessage() {
    // Within the contract's 2,000 code points, over the sink's 2 KiB of UTF-8.
    String big = "é".repeat(ReplyTemplates.MAX_FREE_TEXT_BYTES / 2 + 1);
    assertThat(refused(args(ReplyTemplate.REQUEST_INFO_V1, "customer_name", REF, "question", big)))
        .isEqualTo(ReleaseRefusal.SLOT_BYTES_CAP);
    String max = "é".repeat(ReplyTemplates.MAX_FREE_TEXT_BYTES / 2);
    ReplyTemplates.Bound b =
        bound(args(ReplyTemplate.REQUEST_INFO_V1, "customer_name", REF, "question", max));
    assertThat(b.maxBytes()).isLessThanOrEqualTo(ReplyTemplates.MAX_RENDERED_BYTES);
    ReplyRenderer.Result r = ReplyRenderer.render(b, Map.of("customer_name", "A"));
    assertThat(((ReplyRenderer.Ok) r).rendered().size())
        .isEqualTo(((ReplyRenderer.Ok) r).rendered().text().getBytes(StandardCharsets.UTF_8).length)
        .isLessThanOrEqualTo(ReplyTemplates.MAX_RENDERED_BYTES);
  }

  @Test
  void untrustedProtectedSystemValuesMustRenderInertly() {
    ReplyTemplates.Bound b =
        bound(args(ReplyTemplate.REQUEST_INFO_V1, "customer_name", REF, "question", "Size?"));
    for (String hostile :
        new String[] {
          "<img src=x>", "Alice\nBcc: x", "Alice https://t.test", "", "a".repeat(257), "x@y"
        }) {
      ReplyRenderer.Result r = ReplyRenderer.render(b, Map.of("customer_name", hostile));
      assertThat(r).as(hostile).isInstanceOf(ReplyRenderer.Refused.class);
      assertThat(((ReplyRenderer.Refused) r).reason())
          .isEqualTo(ReleaseRefusal.REFERENCE_VALUE_UNSAFE);
    }
    // The resolved values must be exactly those of the reference slots.
    assertThat(ReplyRenderer.render(b, Map.of())).isInstanceOf(ReplyRenderer.Refused.class);
  }

  @Test
  void theReleaseDigestBindsContentActionAndDestination() {
    ReplyRenderer.Rendered one = new ReplyRenderer.Rendered("Hello");
    ReplyRenderer.Rendered two = new ReplyRenderer.Rendered("Hello!");
    var action =
        new dev.fuzegate.contracts.model.ActionId(
            "act-" + "0".repeat(8) + "-0000-0000-0000-" + "0".repeat(12));
    var sink = new dev.fuzegate.contracts.model.DestinationId("dest-a");
    var other = new dev.fuzegate.contracts.model.DestinationId("dest-b");
    assertThat(one.digest(action, sink)).isNotEqualTo(two.digest(action, sink));
    assertThat(one.digest(action, sink)).isNotEqualTo(one.digest(action, other));
    assertThat(one.digest(action, sink))
        .isEqualTo(new ReplyRenderer.Rendered("Hello").digest(action, sink));
  }
}
