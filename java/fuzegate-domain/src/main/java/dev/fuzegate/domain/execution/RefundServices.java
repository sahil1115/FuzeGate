package dev.fuzegate.domain.execution;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import java.time.Instant;
import java.util.regex.Pattern;

/**
 * Internal wire forms between the broker and the credential-owning executor for the two read-only
 * refund services of Phase 10: trusted resolution (the executor reads the provider and the stored
 * contract; the broker cannot reach the provider) and reconciliation lookup by the committed
 * downstream key. Strictly parsed both ways; not exported contracts. Neither carries a credential,
 * a provider body or a grant.
 */
public final class RefundServices {

  private static final Pattern JOB_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");

  private RefundServices() {}

  /**
   * A request to resolve one refund under a stored contract version.
   *
   * @param tenant tenant of the authenticated run
   * @param task bound task
   * @param contractVersion bound contract version (the executor loads its stored bytes)
   * @param environment the run's environment
   * @param arguments the agent's canonical arguments
   */
  public record ResolutionRequest(
      TenantId tenant,
      TaskId task,
      long contractVersion,
      Environment environment,
      RefundCreateArguments arguments) {

    public static final String SCHEMA_VERSION = "fuzegate.refund-resolution-request.v1";

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("RefundResolutionRequest", "Resolve a refund (internal).")
            .required("schema_version", Types.constant(SCHEMA_VERSION, "Wire version."))
            .required("tenant_id", Types.identifier("Tenant."))
            .required("task_id", Types.identifier("Task."))
            .required("contract_version", Types.integer(1, Integer.MAX_VALUE, "Version."))
            .required("environment", Types.enumOf(Environment.class, "Run environment."))
            .required("arguments", RefundCreateArguments.SCHEMA)
            .build();

    public ResolutionRequest {
      Checks.present(tenant, "tenant_id");
      Checks.present(task, "task_id");
      Checks.range(contractVersion, 1, Integer.MAX_VALUE, "contract_version");
      Checks.present(environment, "environment");
      Checks.present(arguments, "arguments");
    }

    public byte[] bytes() {
      return CanonicalJson.bytes(
          JsonObject.builder()
              .put("schema_version", SCHEMA_VERSION)
              .put("tenant_id", tenant.value())
              .put("task_id", task.value())
              .put("contract_version", contractVersion)
              .put("environment", environment.wire())
              .put("arguments", arguments.toJson())
              .build());
    }

    public static ResolutionRequest parse(byte[] document) {
      return Contracts.parseTrusted(
          document,
          SCHEMA,
          f ->
              new ResolutionRequest(
                  new TenantId(f.string("tenant_id")),
                  new TaskId(f.string("task_id")),
                  f.integer("contract_version"),
                  f.enumValue("environment", Environment.class),
                  f.object("arguments", RefundCreateArguments::fromFields)));
    }
  }

  /**
   * A reconciliation lookup of the refund made with a committed downstream key.
   *
   * @param tenant tenant
   * @param key the committed downstream key (the only key ever sent for the action)
   */
  public record LookupRequest(TenantId tenant, DownstreamKey key) {

    public static final String SCHEMA_VERSION = "fuzegate.refund-lookup-request.v1";

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("RefundLookupRequest", "Look up a refund by key (internal).")
            .required("schema_version", Types.constant(SCHEMA_VERSION, "Wire version."))
            .required("tenant_id", Types.identifier("Tenant."))
            .required("downstream_key", Types.identifier("Committed downstream key."))
            .build();

    public LookupRequest {
      Checks.present(tenant, "tenant_id");
      Checks.present(key, "downstream_key");
    }

    public byte[] bytes() {
      return CanonicalJson.bytes(
          JsonObject.builder()
              .put("schema_version", SCHEMA_VERSION)
              .put("tenant_id", tenant.value())
              .put("downstream_key", key.value())
              .build());
    }

    public static LookupRequest parse(byte[] document) {
      return Contracts.parseTrusted(
          document,
          SCHEMA,
          f ->
              new LookupRequest(
                  new TenantId(f.string("tenant_id")),
                  new DownstreamKey(f.string("downstream_key"))));
    }
  }

  /** What the provider holds for a committed key. */
  public sealed interface LookupAnswer permits Completed, Pending, Failed, Absent {}

  /**
   * A settled refund.
   *
   * @param refund provider reference
   * @param order order refunded
   * @param amount amount refunded
   * @param payment payment refunded to
   */
  public record Completed(ExternalRef refund, ResourceId order, Money amount, ResourceId payment)
      implements LookupAnswer {}

  /**
   * A pending asynchronous refund job.
   *
   * @param refund provider reference
   * @param jobId provider job id
   * @param cancellable whether the provider can still cancel it
   * @param deadline the provider's settlement deadline
   */
  public record Pending(ExternalRef refund, String jobId, boolean cancellable, Instant deadline)
      implements LookupAnswer {
    public Pending {
      Checks.rule(jobId != null && JOB_ID.matcher(jobId).matches(), "job_id", "format");
    }
  }

  /**
   * The provider's job failed: no effect.
   *
   * @param refund provider reference
   */
  public record Failed(ExternalRef refund) implements LookupAnswer {}

  /** The provider holds no refund for the key. */
  public record Absent() implements LookupAnswer {}

  public static final String ANSWER_SCHEMA_VERSION = "fuzegate.refund-lookup.v1";

  public static byte[] bytes(LookupAnswer answer) {
    JsonObject.Builder b = JsonObject.builder().put("schema_version", ANSWER_SCHEMA_VERSION);
    switch (answer) {
      case Completed c ->
          b.put("status", "COMPLETED")
              .put("refund_id", c.refund().value())
              .put("order_id", c.order().value())
              .put("amount", c.amount().toJson())
              .put("payment_id", c.payment().value());
      case Pending p ->
          b.put("status", "PENDING")
              .put("refund_id", p.refund().value())
              .put("job_id", p.jobId())
              .put("cancellable", p.cancellable())
              .put("job_deadline", Timestamps.format(p.deadline()));
      case Failed x -> b.put("status", "FAILED").put("refund_id", x.refund().value());
      case Absent _ -> b.put("status", "ABSENT");
    }
    return CanonicalJson.bytes(b.build());
  }

  public static LookupAnswer parseAnswer(byte[] document) {
    return Contracts.parseTrusted(document, ANSWER_SCHEMA, RefundServices::answer);
  }

  // The status member is one of four fixed values, checked in the decoder.
  public static final ObjectSpec ANSWER_SCHEMA =
      ObjectSpec.builder("RefundLookup", "What the provider holds for a key (internal).")
          .required("schema_version", Types.constant(ANSWER_SCHEMA_VERSION, "Wire version."))
          .required("status", Types.reasonCode("COMPLETED, PENDING, FAILED or ABSENT."))
          .optional("refund_id", Types.identifier("Provider reference."))
          .optional("order_id", Types.identifier("Order."))
          .optional("amount", Money.SCHEMA)
          .optional("payment_id", Types.identifier("Payment."))
          .optional("job_id", Types.identifier(128, "Provider job id."))
          .optional("cancellable", Types.bool("Whether the job can still be cancelled."))
          .optional("job_deadline", Types.timestamp("Settlement deadline."))
          .build();

  private static LookupAnswer answer(Fields f) {
    return switch (f.string("status")) {
      case "COMPLETED" ->
          new Completed(
              new ExternalRef(f.string("refund_id")),
              new ResourceId(f.string("order_id")),
              f.object("amount", Money::fromFields),
              new ResourceId(f.string("payment_id")));
      case "PENDING" ->
          new Pending(
              new ExternalRef(f.string("refund_id")),
              f.string("job_id"),
              f.bool("cancellable"),
              f.timestamp("job_deadline"));
      case "FAILED" -> new Failed(new ExternalRef(f.string("refund_id")));
      case "ABSENT" -> new Absent();
      default -> throw new IllegalArgumentException("unknown lookup status");
    };
  }
}
