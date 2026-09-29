package dev.fuzegate.identity.grant;

import dev.fuzegate.contracts.action.ApprovalGrant;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * An approval grant with its signature. It travels only between trusted services (control to broker
 * and executor, through the database); it is never part of an agent-facing response.
 *
 * @param grant grant payload
 * @param keyId signing key id
 * @param signature base64url Ed25519 signature over the grant (see {@link GrantSigning})
 */
public record SignedGrant(ApprovalGrant grant, String keyId, String signature) {

  static final Pattern KEY_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

  public SignedGrant {
    Objects.requireNonNull(grant, "grant");
    if (keyId == null || !KEY_ID.matcher(keyId).matches()) {
      throw new IllegalArgumentException("key id");
    }
    Objects.requireNonNull(signature, "signature");
  }

  /** Never print a grant's signature: it is a bearer credential for its lifetime. */
  @Override
  public String toString() {
    return "SignedGrant[" + grant.id().value() + ", key " + keyId + "]";
  }
}
