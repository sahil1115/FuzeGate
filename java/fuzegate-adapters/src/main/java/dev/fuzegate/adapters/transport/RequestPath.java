package dev.fuzegate.adapters.transport;

import dev.fuzegate.contracts.model.Identifier;
import java.util.List;
import java.util.regex.Pattern;

/**
 * A request path built only from fixed segments written in adapter code and identifiers that
 * already passed the contract grammar. There is no way to pass a URL, a raw path, a host or an
 * encoded string, so no caller value can add a segment, a query parameter or a different target.
 */
public final class RequestPath {

  private static final Pattern FIXED = Pattern.compile("[a-z0-9][a-z0-9-]{0,63}");
  private static final Pattern VALUE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
  private static final Pattern CURRENCY = Pattern.compile("[A-Z]{3}");
  private static final int MAX_LENGTH = 2_048;

  private final String rendered;

  private RequestPath(String rendered) {
    this.rendered = rendered;
  }

  public static Builder of(String... fixedSegments) {
    Builder builder = new Builder();
    for (String segment : fixedSegments) {
      builder.fixed(segment);
    }
    return builder;
  }

  String rendered() {
    return rendered;
  }

  @Override
  public String toString() {
    return rendered;
  }

  /** Builder; every method validates its input. */
  public static final class Builder {
    private final StringBuilder path = new StringBuilder();
    private final StringBuilder query = new StringBuilder();

    private Builder() {}

    public Builder fixed(String segment) {
      require(FIXED, segment, "fixed segment");
      path.append('/').append(segment);
      return this;
    }

    public Builder id(Identifier id) {
      require(VALUE, id.value(), "identifier");
      path.append('/').append(id.value());
      return this;
    }

    public Builder query(String name, Identifier value) {
      return rawQuery(name, value.value());
    }

    public Builder query(String name, long value) {
      return rawQuery(name, Long.toString(value));
    }

    /** An ISO 4217 currency code (three upper-case letters). */
    public Builder queryCurrency(String name, String currency) {
      require(CURRENCY, currency, "currency");
      return rawQuery(name, currency);
    }

    /** A comma-joined list of identifiers (1 to 32). */
    public Builder query(String name, List<? extends Identifier> values) {
      if (values.isEmpty() || values.size() > 32) {
        throw new IllegalArgumentException("query list must have 1 to 32 values");
      }
      StringBuilder joined = new StringBuilder();
      for (Identifier value : values) {
        require(VALUE, value.value(), "identifier");
        joined.append(joined.isEmpty() ? "" : ",").append(value.value());
      }
      query.append(query.isEmpty() ? '?' : '&').append(fixedName(name)).append('=').append(joined);
      return this;
    }

    private Builder rawQuery(String name, String value) {
      require(VALUE, value, "query value");
      query.append(query.isEmpty() ? '?' : '&').append(fixedName(name)).append('=').append(value);
      return this;
    }

    private static String fixedName(String name) {
      if (!name.matches("[a-z][a-z_]{0,31}")) {
        throw new IllegalArgumentException("query name must be fixed lower-case text");
      }
      return name;
    }

    public RequestPath build() {
      String rendered = path.toString() + query;
      if (path.isEmpty() || rendered.length() > MAX_LENGTH) {
        throw new IllegalArgumentException("request path empty or too long");
      }
      return new RequestPath(rendered);
    }

    private static void require(Pattern pattern, String value, String what) {
      if (value == null || !pattern.matcher(value).matches()) {
        throw new IllegalArgumentException(what + " has an invalid form");
      }
    }
  }
}
