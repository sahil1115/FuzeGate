package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.schema.WireEnum;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.function.Function;

/**
 * Set semantics for contract collections: duplicates are rejected and members are sorted by their
 * wire value, so equivalent sets always produce identical canonical bytes.
 */
public final class Sets {

  private Sets() {}

  public static <E extends Enum<E> & WireEnum> List<E> ofEnums(Collection<E> values, String field) {
    return sortedUnique(values, WireEnum::wire, field);
  }

  public static <T extends Identifier> List<T> ofIds(Collection<T> values, String field) {
    return sortedUnique(values, Identifier::value, field);
  }

  public static <T> List<T> sortedUnique(
      Collection<T> values, Function<T, String> key, String field) {
    List<T> sorted = new ArrayList<>(values);
    sorted.sort(Comparator.comparing(key));
    for (int i = 1; i < sorted.size(); i++) {
      if (key.apply(sorted.get(i)).equals(key.apply(sorted.get(i - 1)))) {
        throw new ContractViolation(ViolationCode.DUPLICATE_SET_ITEM, "/" + field, "duplicate");
      }
    }
    return List.copyOf(sorted);
  }
}
