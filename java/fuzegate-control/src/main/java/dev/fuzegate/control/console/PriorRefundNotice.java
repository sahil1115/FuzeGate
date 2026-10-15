package dev.fuzegate.control.console;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonNull;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.store.Sql;
import dev.fuzegate.control.store.Transactions;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * LUW-P1 (design {@code luw-p1-unresolved-refund-notice-design.md} §3, §16; ADR-0012 and ADR-0019
 * notes): the ADVISORY notice on a console approval read of other refund actions of the caller's
 * tenant, for the same destination and the same order or payment, that have not reached a final
 * outcome. It authorizes, blocks, deduplicates and locks nothing, and it is outside the
 * digest-bound preview, the envelope, the grant, the votes and the evidence.
 *
 * <p>It is observed by ONE call of {@code fuzegate.console_prior_refund_notice} in its own
 * transaction, after the ordinary approval read, under a local 1 s statement timeout ({@code SET
 * LOCAL} ends with that transaction, so nothing leaks through a pooled connection). The function
 * re-checks the caller's ACTIVE principal and refund approver role in the same statement and fails,
 * rather than drops, anything malformed. Here the answer is validated strictly into the closed v1
 * shape; ANY failure (lookup, timeout, unexpected shape) is UNAVAILABLE, never an empty AVAILABLE,
 * and never fails the approval read itself. No retry is added: {@link Transactions} already retries
 * a whole transaction up to 3 times on 40001/40P01 only, and a timeout (57014) is not one of them.
 */
final class PriorRefundNotice {

  static final String SCHEMA = "fuzegate.console-prior-refund-notice.v1";

  /** The application's limit; the database refuses anything outside 1..10. */
  static final int LIMIT = 10;

  private static final Logger LOG = LoggerFactory.getLogger(PriorRefundNotice.class);

  private static final Pattern ID =
      Pattern.compile("^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$");
  private static final Pattern TIME =
      Pattern.compile("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z$");
  private static final Pattern CURRENCY = Pattern.compile("^[A-Z]{3}$");
  private static final Set<String> ACTION_STATES =
      Set.of(
          "PROPOSED",
          "VALIDATED",
          "DENIED",
          "AWAITING_APPROVAL",
          "READY",
          "RESERVED",
          "INTENT_COMMITTED",
          "DISPATCHING",
          "SUCCEEDED",
          "FAILED_NO_EFFECT",
          "UNKNOWN",
          "CANCEL_REQUESTED",
          "CANCELLED",
          "RECONCILED");
  private static final Set<String> RESERVATION_STATES =
      Set.of("HELD", "HELD_UNKNOWN", "SETTLED", "RELEASED");
  private static final Set<String> LEDGER_STATUSES =
      Set.of("RESERVED", "UNKNOWN", "CONFIRMED", "NONE");
  private static final Set<String> ITEM_MEMBERS =
      Set.of(
          "action_id",
          "action_state",
          "reservation_state",
          "effect_status",
          "amount",
          "created_at",
          "same_task",
          "matched_on");
  private static final List<List<String>> MATCHES =
      List.of(List.of("ORDER", "PAYMENT"), List.of("ORDER"), List.of("PAYMENT"));

  /** An unexpected answer: the observation is UNAVAILABLE. */
  private static final class Unexpected extends RuntimeException {
    private static final long serialVersionUID = 1L;

    Unexpected(String reason) {
      super(reason);
    }
  }

  private PriorRefundNotice() {}

  /** Observes the notice for the caller and the reviewed approval; never throws. */
  static JsonObject observe(Transactions tx, HumanPrincipal caller, String approvalId) {
    try {
      Map<String, Object> row =
          tx.run(
              c -> {
                Sql.update(c, "set local statement_timeout = '1s'");
                return Sql.row(
                        c,
                        "select authorized, applicable, observed_at, truncated,"
                            + " jsonb_build_object('items', items)::text as items"
                            + " from fuzegate.console_prior_refund_notice(?, ?, ?, ?)",
                        caller.tenant().value(),
                        caller.principal().value(),
                        approvalId,
                        LIMIT)
                    .orElseThrow(() -> new Unexpected("no observation"));
              });
      return validated(row);
    } catch (RuntimeException e) {
      String state =
          e instanceof Transactions.StoreException store
              ? store.sqlState()
              : e.getClass().getName();
      LOG.warn("prior refund notice unavailable ({})", state);
      return status("UNAVAILABLE");
    }
  }

  private static JsonObject status(String status) {
    return JsonObject.builder().put("schema_version", SCHEMA).put("status", status).build();
  }

  private static JsonObject validated(Map<String, Object> row) {
    if (!(row.get("authorized") instanceof Boolean authorized)) {
      throw new Unexpected("authorized");
    }
    if (!authorized) {
      require(
          row.get("applicable") == null
              && row.get("observed_at") == null
              && row.get("truncated") == null,
          "an unauthorized answer carries nothing");
      return status("NOT_AUTHORIZED");
    }
    if (!(row.get("applicable") instanceof Boolean applicable)) {
      throw new Unexpected("applicable");
    }
    require(row.get("observed_at") != null, "observed_at");
    if (!applicable) {
      require(row.get("truncated") == null, "a non-refund answer carries nothing");
      return status("NOT_APPLICABLE");
    }
    if (!(row.get("truncated") instanceof Boolean truncated)
        || !(row.get("items") instanceof String itemsText)) {
      throw new Unexpected("truncated/items");
    }
    Instant observedAt = Sql.instant(row.get("observed_at")).truncatedTo(ChronoUnit.MILLIS);
    JsonObject wrapper =
        StrictJsonParser.parseObject(
            itemsText.getBytes(StandardCharsets.UTF_8), ParseLimits.TRUSTED_RECORD);
    require(wrapper.members().keySet().equals(Set.of("items")), "items wrapper");
    if (!(wrapper.get("items").orElseThrow() instanceof JsonArray array)) {
      throw new Unexpected("items");
    }
    require(array.items().size() <= LIMIT, "at most ten items");
    require(!truncated || array.items().size() == LIMIT, "truncation needs a full page");
    List<JsonValue> items = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    String previousTime = null;
    String previousId = null;
    for (JsonValue value : array.items()) {
      if (!(value instanceof JsonObject item)) {
        throw new Unexpected("item");
      }
      JsonObject checked = item(item);
      String id = text(checked, "action_id");
      String time = text(checked, "created_at");
      require(seen.add(id), "distinct items");
      if (previousTime != null) {
        int order = time.compareTo(previousTime);
        require(order < 0 || (order == 0 && id.compareTo(previousId) > 0), "ordering");
      }
      previousTime = time;
      previousId = id;
      items.add(checked);
    }
    return JsonObject.builder()
        .put("schema_version", SCHEMA)
        .put("status", "AVAILABLE")
        .put("observed_at", Timestamps.format(observedAt))
        .put("truncated", truncated)
        .put("items", new JsonArray(items))
        .build();
  }

  /** One item, strictly: closed members, known values; nulls become absent members. */
  private static JsonObject item(JsonObject item) {
    require(ITEM_MEMBERS.containsAll(item.members().keySet()), "item members");
    require(item.members().keySet().size() == ITEM_MEMBERS.size(), "item members");
    String id = string(item, "action_id");
    require(ID.matcher(id).matches(), "action_id");
    String state = string(item, "action_state");
    require(ACTION_STATES.contains(state), "action_state");
    Optional<String> reservation = optional(item, "reservation_state");
    reservation.ifPresent(r -> require(RESERVATION_STATES.contains(r), "reservation_state"));
    Optional<String> effect = optional(item, "effect_status");
    effect.ifPresent(e -> require(LEDGER_STATUSES.contains(e), "effect_status"));
    if (!(item.get("amount").orElseThrow() instanceof JsonObject amount)
        || !amount.members().keySet().equals(Set.of("minor_units", "currency"))
        || !(amount.get("minor_units").orElseThrow() instanceof JsonInteger minor)
        || minor.value() <= 0) {
      throw new Unexpected("amount");
    }
    String currency = string(amount, "currency");
    require(CURRENCY.matcher(currency).matches(), "currency");
    String created = string(item, "created_at");
    require(TIME.matcher(created).matches(), "created_at");
    if (!(item.get("same_task").orElseThrow() instanceof JsonBoolean sameTask)) {
      throw new Unexpected("same_task");
    }
    if (!(item.get("matched_on").orElseThrow() instanceof JsonArray matched)) {
      throw new Unexpected("matched_on");
    }
    List<String> on = new ArrayList<>();
    for (JsonValue v : matched.items()) {
      if (!(v instanceof JsonString s)) {
        throw new Unexpected("matched_on");
      }
      on.add(s.value());
    }
    require(MATCHES.contains(on), "matched_on");
    // Something about the action must still be unresolved, or it would not be listed.
    require(
        Set.of(
                    "AWAITING_APPROVAL",
                    "READY",
                    "RESERVED",
                    "INTENT_COMMITTED",
                    "DISPATCHING",
                    "UNKNOWN",
                    "CANCEL_REQUESTED")
                .contains(state)
            || reservation.filter(r -> r.startsWith("HELD")).isPresent()
            || effect.filter(e -> e.equals("RESERVED") || e.equals("UNKNOWN")).isPresent(),
        "an item is unresolved");
    JsonObject.Builder out =
        JsonObject.builder()
            .put("action_id", id)
            .put("action_state", state)
            .putIfPresent("reservation_state", reservation, JsonString::new)
            .putIfPresent("effect_status", effect, JsonString::new)
            .put(
                "amount",
                JsonObject.builder()
                    .put("minor_units", minor.value())
                    .put("currency", currency)
                    .build())
            .put("created_at", created)
            .put("same_task", sameTask.value())
            .putArray("matched_on", on, JsonString::new);
    return out.build();
  }

  private static String string(JsonObject o, String name) {
    if (!(o.get(name).orElseThrow(() -> new Unexpected(name)) instanceof JsonString s)) {
      throw new Unexpected(name);
    }
    return s.value();
  }

  private static Optional<String> optional(JsonObject o, String name) {
    JsonValue v = o.get(name).orElseThrow(() -> new Unexpected(name));
    if (v instanceof JsonNull) {
      return Optional.empty();
    }
    if (!(v instanceof JsonString s)) {
      throw new Unexpected(name);
    }
    return Optional.of(s.value());
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static void require(boolean condition, String reason) {
    if (!condition) {
      throw new Unexpected(reason);
    }
  }
}
