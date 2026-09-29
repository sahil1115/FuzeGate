package dev.fuzegate.verifier;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.verifier.Finding.Code;
import dev.fuzegate.verifier.StreamVerifier.Rec;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

/**
 * Correlates FuzeGate's recorded effects with the provider's own records, keyed by the downstream
 * idempotency key every committed intent records (ADR-0014 §7). A FuzeGate receipt is FuzeGate's
 * claim; only the provider's record corroborates it. Without provider records every receipt is
 * reported as recorded but not independently corroborated, never as proven.
 *
 * <p>Discrepancies are failures: a receipt of success the provider has no record of, a receipt of
 * no effect the provider contradicts, and a provider effect under a key no exported intent
 * explains. An unresolved (UNKNOWN or in-flight) action is reported with what the provider shows,
 * for reconciliation; it is not a discrepancy.
 */
final class ProviderCorrelation {

  private static final ParseLimits LIMITS = new ParseLimits(8_388_608, 4, 1_024, 100_000);

  private ProviderCorrelation() {}

  static JsonObject run(
      Collection<StreamVerifier.Result> streams,
      Optional<byte[]> providerRecords,
      TrustRoot trust,
      List<Finding> failures) {
    // action -> (stream, key, seq); action -> latest recorded outcome
    Map<String, String[]> intents = new LinkedHashMap<>();
    Map<String, String> outcomes = new HashMap<>();
    for (StreamVerifier.Result s : streams) {
      for (Rec r : s.records) {
        Optional<String> action = r.body().optStr("action_id");
        if (action.isEmpty()) {
          continue;
        }
        if (r.type().equals("INTENT_COMMITTED")) {
          Optional<String> key = r.body().optStr("provider_idempotency_key");
          if (key.isPresent()) {
            intents.put(action.get(), new String[] {s.name(), key.get(), Long.toString(r.seq())});
          }
        } else if (r.type().equals("RECEIPT_RECORDED")
            || r.type().equals("RECONCILIATION_RECORDED")) {
          outcomes.put(action.get(), r.body().optStr("outcome").orElse("UNKNOWN"));
        } else if (r.type().equals("ACTION_STATE")
            && r.body().optStr("to_state").equals(Optional.of("CANCELLED"))) {
          // Cancelled before any dispatch (recovery abandons only never-fenced intents).
          outcomes.putIfAbsent(action.get(), "CANCELLED");
        }
      }
    }
    Map<String, Integer> counts = new TreeMap<>();
    if (providerRecords.isEmpty()) {
      for (String action : intents.keySet()) {
        String outcome = outcomes.getOrDefault(action, "NONE");
        counts.merge(
            outcome.equals("SUCCEEDED")
                ? "RECORDED_SUCCESS_NOT_CORROBORATED"
                : "RECORDED_" + outcome + "_NOT_CORROBORATED",
            1,
            Integer::sum);
      }
      return summary("NOT_SUPPLIED", intents.size(), counts);
    }
    Map<String, String> provider = new HashMap<>();
    try {
      Doc d =
          Doc.parse(providerRecords.get(), LIMITS, "provider_records")
              .only(Set.of("schema_version", "tenant_id", "provider", "records"));
      d.constant("schema_version", Formats.PROVIDER_RECORDS);
      if (!d.id("tenant_id").equals(trust.tenant())) {
        throw new Doc.Malformed("provider records for another tenant");
      }
      for (Doc r : d.objects("records")) {
        r.only(Set.of("idempotency_key", "status", "provider_reference"));
        String status = r.str("status");
        if (!status.equals("SUCCEEDED") && !status.equals("FAILED")) {
          throw new Doc.Malformed("provider status must be SUCCEEDED or FAILED");
        }
        if (provider.put(r.str("idempotency_key"), status) != null) {
          throw new Doc.Malformed("provider key listed twice");
        }
      }
    } catch (Doc.Malformed m) {
      failures.add(new Finding(Code.MALFORMED, "-", 0, m.getMessage()));
      return summary("MALFORMED", intents.size(), counts);
    }
    Map<String, String> explained = new HashMap<>();
    for (Map.Entry<String, String[]> e : intents.entrySet()) {
      String action = e.getKey();
      String stream = e.getValue()[0];
      String key = e.getValue()[1];
      long seq = Long.parseLong(e.getValue()[2]);
      explained.put(key, action);
      String outcome = outcomes.getOrDefault(action, "NONE");
      boolean effect = "SUCCEEDED".equals(provider.get(key));
      String result;
      switch (outcome) {
        case "SUCCEEDED" -> {
          result = effect ? "CORROBORATED" : "NOT_CORROBORATED";
          if (!effect) {
            failures.add(
                new Finding(
                    Code.PROVIDER_RECORD_MISSING,
                    stream,
                    seq,
                    "a recorded success has no provider effect for its key"));
          }
        }
        case "FAILED_NO_EFFECT" -> {
          result = effect ? "CONTRADICTED" : "NO_EFFECT_CONSISTENT";
          if (effect) {
            failures.add(
                new Finding(
                    Code.PROVIDER_CONTRADICTS_RECEIPT,
                    stream,
                    seq,
                    "a recorded no-effect outcome has a provider effect"));
          }
        }
        case "CANCELLED" -> {
          result = effect ? "CONTRADICTED" : "CANCELLED_NO_EFFECT_CONSISTENT";
          if (effect) {
            failures.add(
                new Finding(
                    Code.PROVIDER_CONTRADICTS_RECEIPT,
                    stream,
                    seq,
                    "a cancelled, never-dispatched action has a provider effect"));
          }
        }
        default ->
            result = effect ? "UNRESOLVED_PROVIDER_SHOWS_EFFECT" : "UNRESOLVED_NO_PROVIDER_EFFECT";
      }
      counts.merge(result, 1, Integer::sum);
    }
    for (Map.Entry<String, String> p : provider.entrySet()) {
      if (p.getValue().equals("SUCCEEDED") && !explained.containsKey(p.getKey())) {
        counts.merge("UNEXPLAINED_PROVIDER_EFFECT", 1, Integer::sum);
        failures.add(
            new Finding(
                Code.UNEXPLAINED_PROVIDER_EFFECT,
                "-",
                0,
                "a provider effect has no exported intent (outside FuzeGate, or evidence missing)"));
      }
    }
    return summary("SUPPLIED", intents.size(), counts);
  }

  private static JsonObject summary(String status, int intents, Map<String, Integer> counts) {
    JsonObject.Builder c = JsonObject.builder();
    counts.forEach((k, v) -> c.put(k, v));
    return JsonObject.builder()
        .put("provider_records", status)
        .put("intents", intents)
        .put("results", c.build())
        .build();
  }
}
