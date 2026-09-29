package dev.fuzegate.devtools.release;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * DEVELOPMENT-ONLY release signer (Phase 17, ADR-0023). Signs a local release candidate's manifest
 * and provenance statement as DSSE envelopes with Ed25519 from the JDK's own provider (no custom
 * cryptography). The key is a synthetic development key generated for the release identity only: it
 * is never a policy signer, evidence checkpoint key, grant key or service key, and production key
 * custody (an HSM or KMS, separate CI identity, transparency log) is a documented blocker.
 *
 * <p>Depends only on the JDK so it can run as a single source file in the pinned JDK container:
 *
 * <pre>
 *   java ReleaseSigner.java keygen &lt;dir&gt; &lt;key-id&gt;
 *   java ReleaseSigner.java sign &lt;dir&gt; &lt;payload-type&gt; &lt;payload-file&gt; &lt;envelope-out&gt;
 *   java ReleaseSigner.java verify &lt;public-key-json&gt; &lt;envelope&gt; &lt;payload-out&gt;
 * </pre>
 */
public final class ReleaseSigner {

  private static final Pattern KEY_ID = Pattern.compile("[a-z0-9][a-z0-9.-]{0,62}");
  private static final Pattern FIELD =
      Pattern.compile("\"(payloadType|payload|keyid|sig|key_id|public_key)\":\"([^\"]*)\"");

  private ReleaseSigner() {}

  /** DSSE pre-authentication encoding: the only bytes ever signed. */
  static byte[] pae(String payloadType, byte[] payload) {
    byte[] type = payloadType.getBytes(StandardCharsets.UTF_8);
    String header = "DSSEv1 " + type.length + " " + payloadType + " " + payload.length + " ";
    byte[] head = header.getBytes(StandardCharsets.UTF_8);
    byte[] out = new byte[head.length + payload.length];
    System.arraycopy(head, 0, out, 0, head.length);
    System.arraycopy(payload, 0, out, head.length, payload.length);
    return out;
  }

  static String field(String json, String name) {
    Matcher m = FIELD.matcher(json);
    while (m.find()) {
      if (m.group(1).equals(name)) {
        return m.group(2);
      }
    }
    throw new IllegalArgumentException("missing " + name);
  }

  public static void main(String[] args) throws IOException, GeneralSecurityException {
    PrintStream out = System.out;
    if (args.length == 3 && args[0].equals("keygen")) {
      if (!KEY_ID.matcher(args[2]).matches()) {
        throw new IllegalArgumentException("key id");
      }
      Path dir = Path.of(args[1]);
      Files.createDirectories(dir);
      KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
      Path secret = dir.resolve("release-signing.pk8");
      Files.write(secret, pair.getPrivate().getEncoded());
      try {
        Files.setPosixFilePermissions(secret, PosixFilePermissions.fromString("rw-------"));
      } catch (UnsupportedOperationException e) {
        // not a POSIX file system: the directory is uncommitted scratch space
      }
      String pub = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
      Files.writeString(
          dir.resolve("release-signing.pub.json"),
          "{\"key_id\":\""
              + args[2]
              + "\",\"algorithm\":\"Ed25519\",\"public_key\":\""
              + pub
              + "\",\"custody\":\"DEVELOPMENT_ONLY_SYNTHETIC\"}\n");
      out.println(args[2] + " " + fingerprint(pair.getPublic()));
      return;
    }
    if (args.length == 5 && args[0].equals("sign")) {
      Path dir = Path.of(args[1]);
      String keyId = field(Files.readString(dir.resolve("release-signing.pub.json")), "key_id");
      PrivateKey key =
          KeyFactory.getInstance("Ed25519")
              .generatePrivate(
                  new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve("release-signing.pk8"))));
      byte[] payload = Files.readAllBytes(Path.of(args[3]));
      Signature s = Signature.getInstance("Ed25519");
      s.initSign(key);
      s.update(pae(args[2], payload));
      String sig = Base64.getEncoder().encodeToString(s.sign());
      Files.writeString(
          Path.of(args[4]),
          "{\"payloadType\":\""
              + args[2]
              + "\",\"payload\":\""
              + Base64.getEncoder().encodeToString(payload)
              + "\",\"signatures\":[{\"keyid\":\""
              + keyId
              + "\",\"sig\":\""
              + sig
              + "\"}]}\n");
      out.println("SIGNED " + keyId);
      return;
    }
    if (args.length == 4 && args[0].equals("verify")) {
      String pubJson = Files.readString(Path.of(args[1]));
      PublicKey key =
          KeyFactory.getInstance("Ed25519")
              .generatePublic(
                  new X509EncodedKeySpec(Base64.getDecoder().decode(field(pubJson, "public_key"))));
      String envelope = Files.readString(Path.of(args[2]));
      if (!field(envelope, "keyid").equals(field(pubJson, "key_id"))) {
        out.println("FAILED key id");
        System.exit(1);
      }
      byte[] payload = Base64.getDecoder().decode(field(envelope, "payload"));
      Signature s = Signature.getInstance("Ed25519");
      s.initVerify(key);
      s.update(pae(field(envelope, "payloadType"), payload));
      if (!s.verify(Base64.getDecoder().decode(field(envelope, "sig")))) {
        out.println("FAILED signature");
        System.exit(1);
      }
      Files.write(Path.of(args[3]), payload);
      out.println("VERIFIED " + field(envelope, "keyid"));
      return;
    }
    System.err.println(
        "usage: keygen <dir> <key-id> | sign <dir> <type> <payload> <out>"
            + " | verify <pub.json> <envelope> <payload-out>");
    System.exit(2);
  }

  static String fingerprint(PublicKey key) throws GeneralSecurityException {
    return "sha256:"
        + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
  }
}
