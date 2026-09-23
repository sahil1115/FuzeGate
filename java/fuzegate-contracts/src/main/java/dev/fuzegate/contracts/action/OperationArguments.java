package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;

/**
 * Wire wrapper for canonical arguments in trusted records: an object with exactly one member named
 * after the operation (e.g. {@code {"refund.create": {...}}}), so the operation is explicit and the
 * member type is closed.
 */
public final class OperationArguments {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "OperationArguments",
              "Exactly one member, named after the record's operation, holding its arguments.")
          .optional(Operation.SUPPORT_READ.wire(), SupportReadArguments.SCHEMA)
          .optional(Operation.REFUND_CREATE.wire(), RefundCreateArguments.SCHEMA)
          .optional(Operation.CUSTOMER_REPLY.wire(), CustomerReplyArguments.SCHEMA)
          .build();

  private OperationArguments() {}

  public static JsonObject toJson(ActionArguments arguments) {
    return JsonObject.builder().put(arguments.operation().wire(), arguments.toJson()).build();
  }

  public static ActionArguments fromFields(Operation operation, Fields f) {
    for (Operation candidate : ActionArguments.REGISTERED) {
      if (candidate != operation && f.has(candidate.wire())) {
        throw new ContractViolation(
            ViolationCode.CONSTRAINT_VIOLATION,
            f.path(candidate.wire()),
            "arguments for another operation");
      }
    }
    if (!f.has(operation.wire())) {
      throw new ContractViolation(
          ViolationCode.MISSING_FIELD, f.path(operation.wire()), "arguments for the operation");
    }
    return f.object(operation.wire(), a -> ActionArguments.fromFields(operation, a));
  }
}
