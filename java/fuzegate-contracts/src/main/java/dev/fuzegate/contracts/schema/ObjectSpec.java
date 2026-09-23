package dev.fuzegate.contracts.schema;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A closed object: only the declared members are accepted.
 *
 * @param name schema name, unique within the exported catalog
 * @param fields declared members in documentation order
 * @param description human-readable description
 */
public record ObjectSpec(String name, Map<String, FieldSpec> fields, String description)
    implements TypeSpec {

  public ObjectSpec {
    fields = Collections.unmodifiableMap(new LinkedHashMap<>(fields));
  }

  public List<String> requiredNames() {
    List<String> names = new ArrayList<>();
    fields.values().stream().filter(FieldSpec::required).forEach(f -> names.add(f.name()));
    return names;
  }

  public static Builder builder(String name, String description) {
    return new Builder(name, description);
  }

  /** Fluent builder. */
  public static final class Builder {
    private final String name;
    private final String description;
    private final Map<String, FieldSpec> fields = new LinkedHashMap<>();

    private Builder(String name, String description) {
      this.name = name;
      this.description = description;
    }

    public Builder required(String field, TypeSpec type) {
      return add(new FieldSpec(field, type, true));
    }

    public Builder optional(String field, TypeSpec type) {
      return add(new FieldSpec(field, type, false));
    }

    private Builder add(FieldSpec spec) {
      if (fields.putIfAbsent(spec.name(), spec) != null) {
        throw new IllegalStateException("duplicate field " + spec.name() + " in " + name);
      }
      return this;
    }

    public ObjectSpec build() {
      return new ObjectSpec(name, fields, description);
    }
  }
}
