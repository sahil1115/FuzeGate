package dev.fuzegate.evidence;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.verifier.Crypto;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Synthetic evidence streams with correct chain links, canonical bodies and hashes, shaped like the
 * V11 journal's records (the real journal is exercised by the integration tests).
 */
final class Chains {

  static final String TENANT = SampleContracts.TENANT.value();
  static final TaskContract CONTRACT = SampleContracts.taskContract();
  static final String TASK = CONTRACT.taskId().value();
  static final byte[] CONTRACT_BYTES = CanonicalJson.bytes(CONTRACT.toJson());
  static final String CONTRACT_DIGEST = CONTRACT.contractDigest().value();
  static final String OTHER_DIGEST = "sha256:" + "ab".repeat(32);
  static final byte[] OBJECTIVE =
      CanonicalJson.bytes(
          JsonObject.builder()
              .put("payload_class", "TASK_OBJECTIVE")
              .put("tenant_id", TENANT)
              .put("task_id", TASK)
              .put("contract_version", 1)
              .put("salt", "5a17".repeat(16))
              .put("text", CONTRACT.objective())
              .build());
  static final String OBJECTIVE_DIGEST =
      Crypto.digest(DigestDomain.EVIDENCE_PAYLOAD.tag(), OBJECTIVE);

  private Chains() {}

  /** A stream being built: every added record continues the chain. */
  static final class Stream {
    final String kind;
    final String id;
    final List<StoredRecord> records = new ArrayList<>();

    Stream(String kind, String id) {
      this.kind = kind;
      this.id = id;
    }

    Stream add(String type, Map<String, Object> fields) {
      long seq = records.size() + 1L;
      String prev = records.isEmpty() ? Crypto.ZERO_DIGEST : records.getLast().hash();
      JsonObject.Builder b = JsonObject.builder();
      fields.forEach(
          (k, v) -> {
            if (v instanceof Number n) {
              b.put(k, n.longValue());
            } else {
              b.put(k, (String) v);
            }
          });
      b.put("schema_version", "fuzegate.evidence-record.v1")
          .put("hash_domain", DigestDomain.EVIDENCE_RECORD.tag())
          .put("tenant_id", TENANT)
          .put("stream_kind", kind)
          .put("stream_id", id)
          .put("seq", seq)
          .put("prev_hash", prev)
          .put("record_type", type)
          .put("service", "BROKER")
          .put("db_role", "fuzegate_broker")
          .put("recorded_at", "2026-09-29T09:00:00.000Z");
      String body = CanonicalJson.string(b.build());
      records.add(
          new StoredRecord(
              TENANT,
              kind,
              id,
              seq,
              prev,
              Crypto.digest(
                  DigestDomain.EVIDENCE_RECORD.tag(), body.getBytes(StandardCharsets.UTF_8)),
              type,
              body));
      return this;
    }

    Stream lifecycle(String type, String state, long gen, String from, long fromGen) {
      Map<String, Object> f = binding(1, CONTRACT_DIGEST, gen);
      f.put("lifecycle_state", state);
      if (from != null) {
        f.put("from_state", from);
        f.put("from_generation", fromGen);
      }
      f.put("actor_type", "AUTHORIZED_HUMAN");
      f.put("reason_code", "TEST");
      return add(type, f);
    }

    Stream action(
        String type, String action, String operation, long gen, Map<String, Object> extra) {
      return action(type, action, operation, 1, CONTRACT_DIGEST, gen, extra);
    }

    Stream action(
        String type,
        String action,
        String operation,
        long version,
        String digest,
        long gen,
        Map<String, Object> extra) {
      Map<String, Object> f = binding(version, digest, gen);
      f.put("action_id", action);
      f.put("operation", operation);
      f.put("proposal_digest", "sha256:" + "11".repeat(32));
      f.putAll(extra);
      return add(type, f);
    }

    /**
     * Rebuilds the stream with record {@code seq}'s fields changed and every later hash recomputed.
     */
    Stream rewritten(long seq, Map<String, Object> changes) {
      Stream s = new Stream(kind, id);
      for (StoredRecord r : records) {
        Map<String, Object> fields = new LinkedHashMap<>();
        r.parsed()
            .members()
            .forEach(
                (k, v) -> {
                  if (v instanceof dev.fuzegate.contracts.json.JsonString str) {
                    fields.put(k, str.value());
                  } else {
                    fields.put(k, ((dev.fuzegate.contracts.json.JsonInteger) v).value());
                  }
                });
        for (String standard :
            List.of(
                "schema_version",
                "hash_domain",
                "tenant_id",
                "stream_kind",
                "stream_id",
                "seq",
                "prev_hash",
                "record_type",
                "service",
                "db_role",
                "recorded_at")) {
          fields.remove(standard);
        }
        if (r.seq() == seq) {
          fields.putAll(changes);
        }
        s.add(r.type(), fields);
      }
      return s;
    }
  }

  static Map<String, Object> binding(long version, String digest, long gen) {
    Map<String, Object> f = new LinkedHashMap<>();
    f.put("task_id", TASK);
    f.put("contract_version", version);
    f.put("contract_digest", digest);
    f.put("lifecycle_generation", gen);
    return f;
  }

  static Map<String, Object> map(Object... kv) {
    Map<String, Object> m = new LinkedHashMap<>();
    for (int i = 0; i < kv.length; i += 2) {
      m.put((String) kv[i], kv[i + 1]);
    }
    return m;
  }

  /** Version recorded, created, activated; two refunds; the first succeeded; then a pause. */
  static Stream standardTask() {
    Stream s = new Stream("TASK", TASK);
    Map<String, Object> version = new LinkedHashMap<>();
    version.put("task_id", TASK);
    version.put("contract_version", 1);
    version.put("contract_digest", CONTRACT_DIGEST);
    version.put("contract_schema", "fuzegate.task-contract.v1");
    version.put("environment", "SANDBOX");
    version.put("payload_digest", OBJECTIVE_DIGEST);
    version.put("actor_type", "CONTROL_PLANE");
    version.put("reason_code", "VERSION_RECORDED");
    s.add("TASK_VERSION_RECORDED", version);
    s.lifecycle("TASK_CREATED", "DRAFT", 1, null, 0);
    s.lifecycle("TASK_ACTIVATED", "ACTIVE", 2, "DRAFT", 1);
    s.action("ACTION_STATE", "act-1", "refund.create", 2, map("to_state", "RESERVED"));
    s.action(
        "INTENT_COMMITTED",
        "act-1",
        "refund.create",
        2,
        map("provider_idempotency_key", "fg-key-1"));
    s.action("DISPATCH_FENCED", "act-1", "refund.create", 2, map("executor_id", "exec-1"));
    s.action("RECEIPT_RECORDED", "act-1", "refund.create", 2, map("outcome", "SUCCEEDED"));
    s.action("ACTION_STATE", "act-2", "refund.create", 2, map("to_state", "RESERVED"));
    s.action(
        "INTENT_COMMITTED",
        "act-2",
        "refund.create",
        2,
        map("provider_idempotency_key", "fg-key-2"));
    s.action("DISPATCH_FENCED", "act-2", "refund.create", 2, map("executor_id", "exec-1"));
    s.lifecycle("TASK_PAUSED", "PAUSED", 3, "ACTIVE", 2);
    return s;
  }

  /** A tenant stream with one kill-state record. */
  static Stream tenantStream() {
    return new Stream("TENANT", TENANT)
        .add("KILL_STATE", map("kill_generation", 1, "kill_state", "LIVE", "reason_code", "TEST"));
  }
}
