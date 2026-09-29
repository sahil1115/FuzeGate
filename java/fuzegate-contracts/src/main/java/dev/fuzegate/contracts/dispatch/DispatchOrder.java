package dev.fuzegate.contracts.dispatch;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;

/**
 * Internal broker-to-executor dispatch request (Phase 8). It names durable records and carries
 * nothing the executor trusts on its word:
 *
 * <ul>
 *   <li>{@code intent} is the committed execution intent (attempt id, execution envelope, attempt
 *       number). The executor refuses it unless the durable intent record holds exactly these
 *       canonical bytes.
 *   <li>{@code action} is the trusted resolved action. The executor refuses it unless its digest is
 *       the action digest bound, write-once, to the durable action record.
 * </ul>
 *
 * There is no URL, header, credential, SQL, command or grant in it: the executor derives the
 * destination from its own registration, the downstream key from the committed idempotency record
 * and the grant from the grant record. Sent only with a broker service token for the executor
 * audience that is bound to these exact bytes. Not part of the public, exported contract set.
 *
 * @param intent the durable execution intent
 * @param action the resolved action the intent executes
 */
public record DispatchOrder(ExecutionIntent intent, ResolvedAction action) {

  public static final String SCHEMA_VERSION = "fuzegate.dispatch-order.v1";
  public static final ParseLimits LIMITS = new ParseLimits(32_768, 8, 2_048, 64);

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("DispatchOrder", "Internal broker-to-executor dispatch request.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Order version."))
          .required("intent", ExecutionIntent.SCHEMA)
          .required("action", ResolvedAction.SCHEMA)
          .build();

  public DispatchOrder {
    Checks.present(intent, "intent");
    Checks.present(action, "action");
    ExecutionEnvelope envelope = intent.envelope();
    Checks.rule(envelope.actionId().equals(action.actionId()), "action", "not the intent's action");
    Checks.rule(
        envelope.actionDigest().equals(action.actionDigest()),
        "action",
        "action digest differs from the envelope's");
    Checks.rule(envelope.tenant().equals(action.identity().tenant()), "action", "tenant differs");
    Checks.rule(envelope.task().equals(action.task()), "action", "task binding differs");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("intent", intent.toJson())
        .put("action", action.toJson())
        .build();
  }

  /** Strictly parses an order received over the network. */
  public static DispatchOrder parse(byte[] document) {
    return Contracts.parse(document, LIMITS, SCHEMA, DispatchOrder::fromFields);
  }

  public static DispatchOrder fromFields(Fields f) {
    return new DispatchOrder(
        f.object("intent", ExecutionIntent::fromFields),
        f.object("action", ResolvedAction::fromFields));
  }
}
