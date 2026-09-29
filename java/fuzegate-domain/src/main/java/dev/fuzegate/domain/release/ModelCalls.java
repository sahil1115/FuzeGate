package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Money;
import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;

/**
 * The narrow interface a mediated {@code model.generate} would use (Phase 12, source plan section 9
 * and pilot action schemas section 5). <b>Live model calls are not enabled:</b> the decision is
 * open (H-7), {@code model.generate} is unregistered in the capability registry and denied by the
 * decision point, and the only gateway that exists is {@link #DISABLED}. Nothing in the pilot
 * contacts a model provider, and no provider URL or key is configurable.
 *
 * <p>If H-7 is decided for enabling, a Java adapter implementing {@link Gateway} must enforce
 * everything {@link CallSpec} names: a fixed provider destination and model allowlist (never
 * agent-selected), token and spend reservation before the call, a timeout, a maximum output, the
 * executor as the only key holder, and model output labelled untrusted content on the run.
 */
public final class ModelCalls {

  private ModelCalls() {}

  private static final Pattern MODEL = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");

  /**
   * What an enabled call would be bound to (all trusted configuration, none of it from the agent).
   *
   * @param provider registered provider destination
   * @param model allowlisted model id
   * @param maxInputTokens input token ceiling (reserved before the call)
   * @param maxOutputTokens output token ceiling (reserved before the call)
   * @param maxSpend spend ceiling per call (reserved before the call)
   * @param timeout call timeout
   * @param outputLabel labels added to the run for the model's output
   */
  public record CallSpec(
      DestinationId provider,
      String model,
      long maxInputTokens,
      long maxOutputTokens,
      Money maxSpend,
      Duration timeout,
      List<DataClass> outputLabel) {
    public CallSpec {
      Checks.present(provider, "provider");
      Checks.rule(model != null && MODEL.matcher(model).matches(), "model", "allowlisted id");
      Checks.range(maxInputTokens, 1, 1_000_000, "max_input_tokens");
      Checks.range(maxOutputTokens, 1, 100_000, "max_output_tokens");
      Checks.present(maxSpend, "max_spend");
      Checks.rule(
          timeout != null && !timeout.isNegative() && timeout.compareTo(Duration.ofMinutes(2)) <= 0,
          "timeout",
          "at most two minutes");
      outputLabel = List.copyOf(outputLabel);
      Checks.rule(
          outputLabel.contains(DataClass.UNTRUSTED_CONTENT),
          "output_label",
          "model output is untrusted content");
    }
  }

  /** The outcome of a call. */
  public sealed interface Outcome permits Refused {}

  /**
   * The call was refused before any provider contact.
   *
   * @param reason stable reason
   */
  public record Refused(String reason) implements Outcome {}

  /** A model gateway. */
  @FunctionalInterface
  public interface Gateway {
    Outcome generate(CallSpec spec, String boundedInput);
  }

  /** The only gateway in the pilot: every call is refused as UNSUPPORTED, with no contact. */
  public static final Gateway DISABLED = (spec, input) -> new Refused("UNSUPPORTED");
}
