package dev.fuzegate.contracts.task;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.FixturePaths;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Checkpoint A1, table-driven Task Contract schema bounds (AT-TASK-20..22, TINV-10). Each row
 * mutates the valid fixture contract at the JSON level and must be rejected: unbounded or malformed
 * resource selectors, money and time-limit overflow, invalid validity windows, oversized text and
 * collections, and forged lifecycle/authority members.
 */
@Tag("AT-TASK-22")
@Tag("TINV-10")
@Tag("AT-CANON-06")
class TaskContractMutationTableTest {

  private static final String FIXTURE = "task-contract/valid/customer-a-sandbox-refund.json";

  private static JsonObject base() {
    return StrictJsonParser.parseObject(
        FixturePaths.read(FixturePaths.fixtures().resolve(FIXTURE)), ParseLimits.TRUSTED_RECORD);
  }

  private static TaskContract parse(JsonValue tree) {
    return Contracts.parseTrusted(
        CanonicalJson.bytes(tree), TaskContract.SCHEMA, TaskContract::fromFields);
  }

  /** Replaces (or, when the last step names a new member, adds) the value at {@code path}. */
  private static JsonValue set(JsonValue node, List<Object> path, JsonValue value) {
    if (path.isEmpty()) {
      return value;
    }
    Object step = path.get(0);
    List<Object> rest = path.subList(1, path.size());
    if (node instanceof JsonObject object && step instanceof String name) {
      Map<String, JsonValue> members = new LinkedHashMap<>(object.members());
      members.put(name, set(members.getOrDefault(name, new JsonObject(Map.of())), rest, value));
      return new JsonObject(members);
    }
    if (node instanceof JsonArray array && step instanceof Integer index) {
      List<JsonValue> items = new ArrayList<>(array.items());
      items.set(index, set(items.get(index), rest, value));
      return new JsonArray(items);
    }
    throw new IllegalArgumentException("bad path step " + step);
  }

  private static JsonValue selector(String field, List<String> values, long maxMembers) {
    return JsonObject.builder()
        .put("kind", "TICKET")
        .put("mode", "SELECTOR")
        .put(
            "selector",
            JsonObject.builder()
                .put("field", field)
                .put(
                    "values",
                    new JsonArray(values.stream().<JsonValue>map(JsonString::new).toList()))
                .put("membership", "BOUNDED_DYNAMIC")
                .put("max_members", maxMembers)
                .build())
        .build();
  }

  private static List<String> ids(int n) {
    List<String> out = new ArrayList<>();
    for (int i = 0; i < n; i++) {
      out.add("cust-" + i);
    }
    return out;
  }

  record Row(String name, List<Object> path, JsonValue value) {
    @Override
    public String toString() {
      return name;
    }
  }

  static Stream<Row> mutations() {
    List<JsonValue> manyResources = new ArrayList<>();
    for (int i = 0; i < 33; i++) {
      manyResources.add(
          JsonObject.builder()
              .put("kind", "ORDER")
              .put("mode", "EXACT")
              .put("resource_id", "order-" + i)
              .build());
    }
    List<JsonValue> manyWorkloads = new ArrayList<>();
    for (int i = 0; i < 9; i++) {
      manyWorkloads.add(JsonObject.builder().put("workload_id", "wl-" + i).build());
    }
    return Stream.of(
        // Unbounded / malformed selectors.
        new Row(
            "selector with no values",
            List.of("resources", 2),
            selector("CUSTOMER_ID", List.of(), 10)),
        new Row(
            "selector with 33 values",
            List.of("resources", 2),
            selector("CUSTOMER_ID", ids(33), 10)),
        new Row(
            "selector max_members 0", List.of("resources", 2), selector("CUSTOMER_ID", ids(1), 0)),
        new Row(
            "selector max_members 1001",
            List.of("resources", 2),
            selector("CUSTOMER_ID", ids(1), 1001)),
        new Row(
            "wildcard selector value",
            List.of("resources", 2),
            selector("CUSTOMER_ID", List.of("*"), 10)),
        new Row("unknown selector field", List.of("resources", 2), selector("ANY", ids(1), 10)),
        new Row(
            "duplicate selector values",
            List.of("resources", 2),
            selector("CUSTOMER_ID", List.of("c-1", "c-1"), 10)),
        new Row(
            "SELECTOR mode without selector",
            List.of("resources", 2, "mode"),
            new JsonString("SELECTOR")),
        new Row(
            "EXACT with extra 'all' member",
            List.of("resources", 2, "all"),
            new JsonString("true")),
        new Row("33 resource entries", List.of("resources"), new JsonArray(manyResources)),
        new Row(
            "wildcard exact resource id",
            List.of("resources", 2, "resource_id"),
            new JsonString("*")),
        // Money and time-limit overflow.
        new Row(
            "spend with unknown currency",
            List.of("ceilings", "max_total_spend", "currency"),
            new JsonString("XXZ")),
        new Row(
            "spend with lowercase currency",
            List.of("ceilings", "max_single_spend", "currency"),
            new JsonString("usd")),
        new Row(
            "max duration over 30 days",
            List.of("ceilings", "max_duration_seconds"),
            new JsonInteger(30L * 24 * 3600 + 1)),
        new Row(
            "max duration zero", List.of("ceilings", "max_duration_seconds"), new JsonInteger(0)),
        new Row(
            "retries above bound",
            List.of("ceilings", "max_retries_per_action"),
            new JsonInteger(6)),
        new Row("negative effects", List.of("ceilings", "max_effects"), new JsonInteger(-1)),
        new Row(
            "validity longer than 90 days",
            List.of("validity", "expires_at"),
            new JsonString("2026-12-23T00:00:00.001Z")),
        new Row(
            "validity ends before it starts",
            List.of("validity", "expires_at"),
            new JsonString("2026-09-22T00:00:00.000Z")),
        new Row(
            "timestamp without milliseconds",
            List.of("validity", "expires_at"),
            new JsonString("2026-09-30T00:00:00Z")),
        new Row(
            "timestamp with offset",
            List.of("validity", "expires_at"),
            new JsonString("2026-09-30T00:00:00.000+01:00")),
        new Row(
            "year 10000",
            List.of("validity", "expires_at"),
            new JsonString("+10000-01-01T00:00:00.000Z")),
        // Text and collection bounds.
        new Row(
            "objective over 2000 code points",
            List.of("objective"),
            new JsonString("x".repeat(2001))),
        new Row("nine workloads", List.of("workloads"), new JsonArray(manyWorkloads)),
        new Row("lowercase environment", List.of("environment"), new JsonString("sandbox")),
        new Row("contract version zero", List.of("contract_version"), new JsonInteger(0)),
        // Forged lifecycle state and authority members inside the contract.
        new Row("forged lifecycle generation", List.of("lifecycle_generation"), new JsonInteger(7)),
        new Row("forged task state", List.of("task_state"), new JsonString("ACTIVE")),
        new Row(
            "forged contract digest",
            List.of("contract_digest"),
            new JsonString("sha256:" + "a".repeat(64))),
        new Row("forged approval", List.of("approved"), new JsonString("true")),
        new Row(
            "forged risk in ceilings", List.of("ceilings", "risk_level"), new JsonString("low")));
  }

  @Test
  void theUnmutatedFixtureIsValid() {
    assertThat(parse(base()).taskId().value()).isEqualTo("task-refund-cust-a-0001");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("mutations")
  void everyMutationIsRejected(Row row) {
    JsonValue mutated = set(base(), row.path(), row.value());
    ContractViolation violation = null;
    try {
      parse(mutated);
    } catch (ContractViolation v) {
      violation = v;
    }
    assertThat(violation).as(row.name() + " must be rejected").isNotNull();
    if (row.name().startsWith("forged")) {
      assertThat(violation.code())
          .as(row.name())
          .isIn(ViolationCode.UNTRUSTED_AUTHORITY_FIELD, ViolationCode.UNKNOWN_FIELD);
    }
  }

  @Test
  void spendBeyondTheIJsonRangeIsRejectedBeforeAnyArithmetic() {
    String canonical = CanonicalJson.string(base());
    assertThat(canonical).contains("\"minor_units\":5000");
    for (String overflow : List.of("9007199254740992", "18446744073709551616", "5000.5", "5e3")) {
      byte[] bytes =
          canonical
              .replace("\"minor_units\":5000", "\"minor_units\":" + overflow)
              .getBytes(StandardCharsets.UTF_8);
      ContractViolation violation = null;
      try {
        Contracts.parseTrusted(bytes, TaskContract.SCHEMA, TaskContract::fromFields);
      } catch (ContractViolation v) {
        violation = v;
      }
      assertThat(violation).as(overflow).isNotNull();
      assertThat(violation.code())
          .as(overflow)
          .isIn(ViolationCode.NUMBER_OUT_OF_RANGE, ViolationCode.NON_INTEGER_NUMBER);
    }
  }
}
