package dev.fuzegate.domain.execution;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.domain.idempotency.DownstreamKey;

/**
 * Internal wire forms between the broker and the credential-owning executor for the two read-only
 * reply services (Phase 12): resolution of a {@code customer.reply} against the provider, the
 * stored contract and the typed-reference records, and reconciliation lookup by the committed
 * downstream key. Strictly parsed both ways; not exported contracts. Neither carries a credential,
 * a recipient address, a raw reference value or message content.
 */
public final class ReplyServices {

  private ReplyServices() {}

  /**
   * A request to resolve one reply under a stored contract version, for one run.
   *
   * @param tenant tenant of the authenticated run
   * @param task bound task
   * @param contractVersion bound contract version
   * @param environment the run's environment
   * @param run the run (typed references must have been issued to it)
   * @param arguments the agent's canonical arguments
   */
  public record ResolutionRequest(
      TenantId tenant,
      TaskId task,
      long contractVersion,
      Environment environment,
      RunId run,
      CustomerReplyArguments arguments) {

    public static final String SCHEMA_VERSION = "fuzegate.reply-resolution-request.v1";

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("ReplyResolutionRequest", "Resolve a reply (internal).")
            .required("schema_version", Types.constant(SCHEMA_VERSION, "Wire version."))
            .required("tenant_id", Types.identifier("Tenant."))
            .required("task_id", Types.identifier("Task."))
            .required("contract_version", Types.integer(1, Integer.MAX_VALUE, "Version."))
            .required("environment", Types.enumOf(Environment.class, "Run environment."))
            .required("run_id", Types.identifier("Run."))
            .required("arguments", CustomerReplyArguments.SCHEMA)
            .build();

    public ResolutionRequest {
      Checks.present(tenant, "tenant_id");
      Checks.present(task, "task_id");
      Checks.range(contractVersion, 1, Integer.MAX_VALUE, "contract_version");
      Checks.present(environment, "environment");
      Checks.present(run, "run_id");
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
              .put("run_id", run.value())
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
                  new RunId(f.string("run_id")),
                  f.object("arguments", CustomerReplyArguments::fromFields)));
    }
  }

  /**
   * A reconciliation lookup of the reply sent with a committed downstream key.
   *
   * @param tenant tenant
   * @param key the committed downstream key
   */
  public record LookupRequest(TenantId tenant, DownstreamKey key) {

    public static final String SCHEMA_VERSION = "fuzegate.reply-lookup-request.v1";

    public static final ObjectSpec SCHEMA =
        ObjectSpec.builder("ReplyLookupRequest", "Look up a reply by key (internal).")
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

  /** What the sink holds for a committed key. */
  public sealed interface LookupAnswer permits Delivered, Absent {}

  /**
   * A delivered reply.
   *
   * @param reply the sink's reference
   * @param ticket the ticket it answered
   * @param bytes bytes delivered
   */
  public record Delivered(ExternalRef reply, ResourceId ticket, long bytes)
      implements LookupAnswer {}

  /** Nothing was delivered with the key. */
  public record Absent() implements LookupAnswer {}

  private static final ObjectSpec ANSWER =
      ObjectSpec.builder("ReplyLookupAnswer", "What the sink holds for a key (internal).")
          .required("schema_version", Types.constant("fuzegate.reply-lookup-answer.v1", "Wire."))
          .required("status", Types.reasonCode("DELIVERED or ABSENT."))
          .optional("reply_id", Types.identifier(128, "Sink reference."))
          .optional("ticket_id", Types.identifier("Ticket."))
          .optional("bytes", Types.integer(0, 65_536, "Bytes delivered."))
          .build();

  public static byte[] answerBytes(LookupAnswer answer) {
    JsonObject.Builder b =
        JsonObject.builder().put("schema_version", "fuzegate.reply-lookup-answer.v1");
    switch (answer) {
      case Delivered d ->
          b.put("status", "DELIVERED")
              .put("reply_id", d.reply().value())
              .put("ticket_id", d.ticket().value())
              .put("bytes", d.bytes());
      case Absent a -> b.put("status", "ABSENT");
    }
    return CanonicalJson.bytes(b.build());
  }

  public static LookupAnswer parseAnswer(byte[] document) {
    return Contracts.parseTrusted(
        document,
        ANSWER,
        f ->
            switch (f.string("status")) {
              case "DELIVERED" ->
                  new Delivered(
                      new ExternalRef(f.string("reply_id")),
                      new ResourceId(f.string("ticket_id")),
                      f.integer("bytes"));
              case "ABSENT" -> new Absent();
              default -> throw new IllegalArgumentException("unknown lookup status");
            });
  }
}
