package dev.fuzegate.contracts.digest;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.schema.Types;

/**
 * A SHA-256 digest in wire form {@code sha256:<64 lowercase hex>}.
 *
 * @param value wire form
 */
public record Digest(String value) {

  public Digest {
    if (value == null || !Types.DIGEST.matcher(value).matches()) {
      throw new ContractViolation(ViolationCode.INVALID_VALUE, "", "digest format");
    }
  }

  @Override
  public String toString() {
    return value;
  }
}
