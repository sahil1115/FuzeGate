package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.WireEnum;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * A typed reference (PiiRef or SecretRef, source plan section 9): an opaque handle an agent may
 * hold and put into a typed template slot in place of a raw value it does not need to see. The
 * handle is bound to the tenant and the run it was issued to, names its field and data class, and
 * the data subject it concerns. Only the executor resolves it, and only inside an authorized
 * release path; a SecretRef is never released at all.
 *
 * @param id handle ({@code pii_} or {@code sec_} and 26 base32 characters)
 * @param tenant tenant it was issued in
 * @param run run it was issued to
 * @param task task the issuing read was bound to
 * @param field the value it stands for
 * @param subject customer the value concerns
 * @param source protected-system resource the value is read from
 * @param issuedAt when it was issued
 * @param expiresAt when it stops resolving
 */
public record TypedReference(
    String id,
    TenantId tenant,
    RunId run,
    TaskId task,
    Field field,
    ResourceId subject,
    ResourceRef source,
    Instant issuedAt,
    Instant expiresAt) {

  /** How long a handle resolves (the length of a working run, not a durable identifier). */
  public static final Duration LIFETIME = Duration.ofHours(8);

  /** The handle grammar. */
  public static final Pattern ID = Pattern.compile("(pii|sec)_[a-z2-7]{26}");

  private static final char[] BASE32 = "abcdefghijklmnopqrstuvwxyz234567".toCharArray();

  /** What kind of value a reference stands for. */
  public enum Kind implements WireEnum {
    /** Personal data: releasable only where the release policy allows its class. */
    PII("pii"),
    /** Secrets: never released and never declassified. */
    SECRET("sec");

    private final String prefix;

    Kind(String prefix) {
      this.prefix = prefix;
    }

    public String prefix() {
      return prefix;
    }
  }

  /** The fields a reference can stand for, with their kind and data class. */
  public enum Field implements WireEnum {
    CUSTOMER_DISPLAY_NAME("customer.display_name", Kind.PII, DataClass.CUSTOMER_PII),
    ORDER_PAYMENT_INSTRUMENT("order.payment_instrument", Kind.PII, DataClass.PAYMENT),
    INTEGRATION_SECRET("integration.secret", Kind.SECRET, DataClass.SECRET);

    private final String wire;
    private final Kind kind;
    private final DataClass dataClass;

    Field(String wire, Kind kind, DataClass dataClass) {
      this.wire = wire;
      this.kind = kind;
      this.dataClass = dataClass;
    }

    @Override
    public String wire() {
      return wire;
    }

    public Kind kind() {
      return kind;
    }

    public DataClass dataClass() {
      return dataClass;
    }

    /** The field with this wire name, if any. */
    public static Optional<Field> ofWire(String wire) {
      for (Field f : values()) {
        if (f.wire.equals(wire)) {
          return Optional.of(f);
        }
      }
      return Optional.empty();
    }
  }

  public TypedReference {
    Checks.rule(id != null && ID.matcher(id).matches(), "reference_id", "format");
    Checks.present(tenant, "tenant_id");
    Checks.present(run, "run_id");
    Checks.present(task, "task_id");
    Checks.present(field, "field");
    Checks.rule(id.startsWith(field.kind().prefix() + "_"), "reference_id", "kind prefix");
    Checks.present(subject, "subject");
    Checks.present(source, "source");
    Checks.present(issuedAt, "issued_at");
    Checks.present(expiresAt, "expires_at");
    Checks.rule(expiresAt.isAfter(issuedAt), "expires_at", "after issue");
  }

  public Kind kind() {
    return field.kind();
  }

  /** A fresh handle of this kind (130 random bits). */
  public static String newId(Kind kind, SecureRandom random) {
    StringBuilder b = new StringBuilder(kind.prefix()).append('_');
    for (int i = 0; i < 26; i++) {
      b.append(BASE32[random.nextInt(32)]);
    }
    return b.toString();
  }
}
