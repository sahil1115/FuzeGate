package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.action.OutcomeReceipt;
import java.util.Objects;
import java.util.regex.Pattern;

/** What one dispatch request came to. Nothing in it is provider or credential content. */
public sealed interface DispatchResult {

  /**
   * Refused before the provider was asked to do anything.
   *
   * @param reason stable refusal
   * @param detail a stable sub-code for trusted evidence (e.g. the changed grant field); never free
   *     text from a provider or a caller
   */
  record Refused(DispatchRefusal reason, String detail) implements DispatchResult {

    private static final Pattern DETAIL = Pattern.compile("[A-Za-z0-9_.,-]{0,256}");

    public Refused {
      Objects.requireNonNull(reason, "reason");
      if (detail == null || !DETAIL.matcher(detail).matches()) {
        throw new IllegalArgumentException("detail must be a stable code");
      }
    }

    static Refused of(DispatchRefusal reason) {
      return new Refused(reason, "");
    }

    static Refused of(DispatchRefusal reason, String detail) {
      return new Refused(reason, detail);
    }
  }

  /**
   * The action was fenced and sent (or refused by the adapter's own pre-send check); the receipt is
   * the bounded, sanitized record of the outcome.
   *
   * @param receipt the outcome receipt (SUCCEEDED, FAILED_NO_EFFECT or UNKNOWN)
   * @param recorded the receipt and the action's outcome were recorded durably; when false the
   *     outcome must be treated as UNKNOWN and reconciled (the action stays DISPATCHING)
   * @param replayed the provider replayed an earlier result for the same downstream key
   */
  record Dispatched(OutcomeReceipt receipt, boolean recorded, boolean replayed)
      implements DispatchResult {

    public Dispatched {
      Objects.requireNonNull(receipt, "receipt");
    }
  }
}
