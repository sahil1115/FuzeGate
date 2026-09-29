package dev.fuzegate.evidence;

import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;

/**
 * One evidence record exactly as stored: stream position, chain links, type and the canonical body
 * (the stored UTF-8 bytes, as text).
 *
 * @param tenant tenant id
 * @param kind TASK or TENANT
 * @param stream the task id or the tenant id
 * @param seq sequence number from 1
 * @param prevHash the previous record's hash
 * @param hash this record's hash
 * @param type record type
 * @param body canonical body
 */
public record StoredRecord(
    String tenant,
    String kind,
    String stream,
    long seq,
    String prevHash,
    String hash,
    String type,
    String body) {

  private static final ParseLimits LIMITS = new ParseLimits(16_384, 1, 1_024, 64);

  public StoredRecord {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(kind, "kind");
    Objects.requireNonNull(stream, "stream");
    Objects.requireNonNull(prevHash, "prevHash");
    Objects.requireNonNull(hash, "hash");
    Objects.requireNonNull(type, "type");
    Objects.requireNonNull(body, "body");
  }

  JsonObject parsed() {
    return StrictJsonParser.parseObject(body.getBytes(StandardCharsets.UTF_8), LIMITS);
  }

  Optional<String> string(String name) {
    Optional<JsonValue> v = parsed().get(name);
    return v.isPresent() && v.get() instanceof JsonString s
        ? Optional.of(s.value())
        : Optional.empty();
  }

  Optional<Long> integer(String name) {
    Optional<JsonValue> v = parsed().get(name);
    return v.isPresent() && v.get() instanceof JsonInteger n
        ? Optional.of(n.value())
        : Optional.empty();
  }

  JsonObject toExport() {
    return JsonObject.builder()
        .put("seq", seq)
        .put("prev_hash", prevHash)
        .put("record_hash", hash)
        .put("record_type", type)
        .put("body", body)
        .build();
  }
}
