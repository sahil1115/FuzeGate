package dev.fuzegate.contracts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.DurableEffect;
import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.action.Reservation;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ReleaseStatus;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.task.TaskBinding;
import dev.fuzegate.contracts.task.TaskChangeRequest;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLifecycleEvent;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Every contract serializes to canonical bytes and decodes back to an equal value through the full
 * strict path (parse, closed-schema validation, constructor rules). AT-CANON-05.
 */
@Tag("AT-CANON-05")
class ContractRoundTripTest {

  record Case(
      String name, Object value, JsonObject json, ObjectSpec spec, Function<Fields, ?> decoder) {}

  private static Case c(
      String name, Object value, JsonObject json, ObjectSpec spec, Function<Fields, ?> decoder) {
    return new Case(name, value, json, spec, decoder);
  }

  static Stream<Arguments> contracts() {
    ResolvedAction action = SampleContracts.resolvedRefund();
    Decision decision = SampleContracts.decision();
    ApprovalEnvelope envelope = SampleContracts.envelope();
    ApprovalGrant grant = SampleContracts.grant();
    Reservation reservation = SampleContracts.reservation();
    ExecutionEnvelope executionEnvelope = SampleContracts.executionEnvelope();
    ExecutionIntent intent = SampleContracts.intent();
    OutcomeReceipt succeeded = SampleContracts.receipt(ExecutionOutcome.SUCCEEDED);
    OutcomeReceipt unknown = SampleContracts.receipt(ExecutionOutcome.UNKNOWN);
    DurableEffect effect = SampleContracts.effect();
    TaskContract contract = SampleContracts.taskContract();
    TaskBinding binding = SampleContracts.binding();
    TaskChangeRequest change = SampleContracts.changeRequest();
    TaskLifecycleEvent event = SampleContracts.activation();
    ActionStatusView status =
        new ActionStatusView(
            new ActionId("act-0001"),
            ActionState.SUCCEEDED,
            ReleaseStatus.WITHHELD,
            Optional.empty(),
            Optional.empty());
    ErrorResponse error = new ErrorResponse("TASK_UNAVAILABLE", Optional.empty(), Optional.empty());
    return List.of(
            c(
                "ResolvedAction",
                action,
                action.toJson(),
                ResolvedAction.SCHEMA,
                ResolvedAction::fromFields),
            c("Decision", decision, decision.toJson(), Decision.SCHEMA, Decision::fromFields),
            c(
                "ApprovalEnvelope",
                envelope,
                envelope.toJson(),
                ApprovalEnvelope.SCHEMA,
                ApprovalEnvelope::fromFields),
            c(
                "ApprovalGrant",
                grant,
                grant.toJson(),
                ApprovalGrant.SCHEMA,
                ApprovalGrant::fromFields),
            c(
                "Reservation",
                reservation,
                reservation.toJson(),
                Reservation.SCHEMA,
                Reservation::fromFields),
            c(
                "ExecutionEnvelope",
                executionEnvelope,
                executionEnvelope.toJson(),
                ExecutionEnvelope.SCHEMA,
                ExecutionEnvelope::fromFields),
            c(
                "ExecutionIntent",
                intent,
                intent.toJson(),
                ExecutionIntent.SCHEMA,
                ExecutionIntent::fromFields),
            c(
                "OutcomeReceipt SUCCEEDED",
                succeeded,
                succeeded.toJson(),
                OutcomeReceipt.SCHEMA,
                OutcomeReceipt::fromFields),
            c(
                "OutcomeReceipt UNKNOWN",
                unknown,
                unknown.toJson(),
                OutcomeReceipt.SCHEMA,
                OutcomeReceipt::fromFields),
            c(
                "DurableEffect",
                effect,
                effect.toJson(),
                DurableEffect.SCHEMA,
                DurableEffect::fromFields),
            c(
                "TaskContract",
                contract,
                contract.toJson(),
                TaskContract.SCHEMA,
                TaskContract::fromFields),
            c(
                "TaskBinding",
                binding,
                binding.toJson(),
                TaskBinding.SCHEMA,
                TaskBinding::fromFields),
            c(
                "TaskChangeRequest",
                change,
                change.toJson(),
                TaskChangeRequest.SCHEMA,
                TaskChangeRequest::fromFields),
            c(
                "TaskLifecycleEvent",
                event,
                event.toJson(),
                TaskLifecycleEvent.SCHEMA,
                TaskLifecycleEvent::fromFields),
            c(
                "ActionStatus",
                status,
                status.toJson(),
                ActionStatusView.SCHEMA,
                ActionStatusView::fromFields),
            c(
                "ErrorResponse",
                error,
                error.toJson(),
                ErrorResponse.SCHEMA,
                ErrorResponse::fromFields))
        .stream()
        .map(x -> Arguments.of(x.name(), x));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("contracts")
  void roundTripsThroughCanonicalBytes(String name, Case c) {
    byte[] canonical = CanonicalJson.bytes(c.json());
    Object decoded = Contracts.parseTrusted(canonical, c.spec(), c.decoder());
    assertThat(decoded).as(name).isEqualTo(c.value());
    assertThat(CanonicalJson.bytes(((dev.fuzegate.contracts.json.JsonValue) toJson(decoded))))
        .as(name + " canonical bytes are stable")
        .isEqualTo(canonical);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("contracts")
  void closedSchemasRejectUnknownMembers(String name, Case c) {
    String json = new String(CanonicalJson.bytes(c.json()), StandardCharsets.UTF_8);
    byte[] extended =
        (json.substring(0, json.length() - 1) + ",\"zz_extra\":1}")
            .getBytes(StandardCharsets.UTF_8);
    assertThatThrownBy(() -> Contracts.parseTrusted(extended, c.spec(), c.decoder()))
        .isInstanceOf(ContractViolation.class)
        .extracting(e -> ((ContractViolation) e).code())
        .isEqualTo(ViolationCode.UNKNOWN_FIELD);
  }

  @Test
  void taskContractFixtureMatchesTheJavaSample() {
    byte[] fixture =
        FixturePaths.read(
            FixturePaths.fixtures().resolve("task-contract/valid/customer-a-sandbox-refund.json"));
    TaskContract parsed =
        Contracts.parseTrusted(fixture, TaskContract.SCHEMA, TaskContract::fromFields);
    assertThat(parsed).isEqualTo(SampleContracts.taskContract());
    assertThat(parsed.contractDigest()).isEqualTo(SampleContracts.taskContract().contractDigest());
  }

  private static Object toJson(Object value) {
    try {
      return value.getClass().getMethod("toJson").invoke(value);
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
  }
}
