package dev.fuzegate.contracts.dispatch;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.ReservationId;
import java.util.Optional;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint C1: outbox reconstruction (ADR-0014). The worker rebuilds a dispatch only from the
 * stored order bytes; these properties show that reconstruction is exact and that stored bytes
 * cannot be edited into a different action for the same intent.
 *
 * <ul>
 *   <li>The canonical order parses back to the same order, re-serializes to the same bytes and has
 *       the same order digest (the value stored beside it).
 *   <li>Any single byte change either fails the strict parse, or yields an order whose intent
 *       differs from the committed intent (which the executor compares byte for byte with the
 *       durable intent row), or changes only the action's correlation fields (request id,
 *       idempotency key, request digest, resolution time), which the action digest excludes by
 *       design: the action's material cannot change while its intent stays the same, because the
 *       order binds the action digest through the intent's envelope.
 * </ul>
 */
@Tag("AT-INTENT-01")
@Tag("INV-08")
class OutboxOrderPropertiesTest {

  static DispatchOrder order(String orderId, long minor, int attempt) {
    ResolvedAction action = SampleContracts.resolvedRefund(orderId, minor);
    ExecutionEnvelope sample = SampleContracts.executionEnvelope();
    ExecutionEnvelope envelope =
        new ExecutionEnvelope(
            action.actionId(),
            action.actionDigest(),
            sample.tenant(),
            sample.task(),
            sample.state(),
            sample.executor(),
            new ReservationId("rsv-" + orderId),
            Optional.empty(),
            Optional.empty(),
            new IdempotencyKey("prov-idem-" + orderId),
            sample.notAfter());
    return new DispatchOrder(
        new ExecutionIntent(
            new IntentId("att-" + attempt + "-" + action.actionId().value()),
            envelope,
            envelope.digest(),
            attempt,
            SampleContracts.T0.plusSeconds(700)),
        action);
  }

  @Provide
  Arbitrary<DispatchOrder> orders() {
    return Combinators.combine(
            Arbitraries.strings()
                .withCharRange('a', 'z')
                .withCharRange('0', '9')
                .ofMinLength(1)
                .ofMaxLength(16)
                .map(s -> "order-" + s),
            Arbitraries.longs().between(1, 1_000_000),
            Arbitraries.integers().between(1, 16))
        .as(OutboxOrderPropertiesTest::order);
  }

  @Property(tries = 1_000, seed = "20260926901")
  void theStoredOrderReconstructsExactly(@ForAll("orders") DispatchOrder order) {
    byte[] stored = CanonicalJson.bytes(order.toJson());
    DispatchOrder rebuilt = DispatchOrder.parse(stored);
    assertThat(rebuilt).isEqualTo(order);
    assertThat(CanonicalJson.bytes(rebuilt.toJson())).isEqualTo(stored);
    assertThat(Digests.of(DigestDomain.DISPATCH_ORDER, rebuilt.toJson()))
        .isEqualTo(Digests.of(DigestDomain.DISPATCH_ORDER, order.toJson()));
    assertThat(CanonicalJson.bytes(rebuilt.intent().toJson()))
        .isEqualTo(CanonicalJson.bytes(order.intent().toJson()));
  }

  @Property(tries = 5_000, seed = "20260926902")
  void noByteChangeKeepsTheIntentWhileChangingTheAction(
      @ForAll("orders") DispatchOrder order,
      @ForAll @IntRange(min = 0, max = 1_000_000) int position,
      @ForAll @IntRange(min = 1, max = 255) int xor) {
    byte[] stored = CanonicalJson.bytes(order.toJson());
    byte[] edited = stored.clone();
    edited[position % edited.length] ^= (byte) xor;
    DispatchOrder parsed;
    try {
      parsed = DispatchOrder.parse(edited);
    } catch (ContractViolation e) {
      return;
    }
    assertThat(parsed).isNotEqualTo(order);
    if (parsed.intent().equals(order.intent())) {
      // Only the action's correlation fields, which the action digest excludes by design, can
      // change without changing the intent. The executor compares the request digest and the
      // idempotency key with the durable action row, and never sends the request id or the
      // resolution time; the material the provider request is built from is fixed by the digest.
      ResolvedAction a = parsed.action();
      ResolvedAction b = order.action();
      assertThat(a.actionDigest()).isEqualTo(b.actionDigest());
      assertThat(a.arguments()).isEqualTo(b.arguments());
      assertThat(a.targets()).isEqualTo(b.targets());
      assertThat(a.destination()).isEqualTo(b.destination());
      assertThat(a.effect()).isEqualTo(b.effect());
      assertThat(
              !a.requestId().equals(b.requestId())
                  || !a.idempotencyKey().equals(b.idempotencyKey())
                  || !a.requestDigest().equals(b.requestDigest())
                  || !a.resolvedAt().equals(b.resolvedAt()))
          .isTrue();
    }
    assertThat(Digests.of(DigestDomain.DISPATCH_ORDER, parsed.toJson()))
        .isNotEqualTo(Digests.of(DigestDomain.DISPATCH_ORDER, order.toJson()));
  }
}
