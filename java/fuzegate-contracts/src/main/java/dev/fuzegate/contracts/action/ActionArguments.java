package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import java.util.List;

/**
 * Operation-specific arguments. Arguments name targets only by opaque identifiers; recipients,
 * destinations, accounts and URLs are never caller-settable (docs/pilot-action-schemas.md).
 */
public sealed interface ActionArguments
    permits SupportReadArguments, RefundCreateArguments, CustomerReplyArguments {

  /** Operations accepted in {@code fuzegate.action-proposal.v1}; model.generate is unregistered. */
  List<Operation> REGISTERED =
      List.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY);

  Operation operation();

  JsonObject toJson();

  static ObjectSpec schemaFor(Operation operation) {
    return switch (operation) {
      case SUPPORT_READ -> SupportReadArguments.SCHEMA;
      case REFUND_CREATE -> RefundCreateArguments.SCHEMA;
      case CUSTOMER_REPLY -> CustomerReplyArguments.SCHEMA;
      case MODEL_GENERATE ->
          throw new ContractViolation(
              ViolationCode.UNSUPPORTED_ACTION, "/action", "operation is not registered");
    };
  }

  static ActionArguments fromFields(Operation operation, Fields f) {
    return switch (operation) {
      case SUPPORT_READ -> SupportReadArguments.fromFields(f);
      case REFUND_CREATE -> RefundCreateArguments.fromFields(f);
      case CUSTOMER_REPLY -> CustomerReplyArguments.fromFields(f);
      case MODEL_GENERATE ->
          throw new ContractViolation(
              ViolationCode.UNSUPPORTED_ACTION, "/action", "operation is not registered");
    };
  }
}
