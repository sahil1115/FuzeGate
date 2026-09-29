package dev.fuzegate.policy;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.policy.cedar.CedarSchema;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Request;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.RequestType;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Response;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Verdict;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * A deliberately misbehaving evaluator process for {@code ProcessEvaluatorTest}. It answers LOAD
 * normally and misbehaves on EVALUATE according to its mode, so the broker side's deadline, kill
 * and protocol checks can be exercised with real processes.
 */
public final class FakeEvaluatorMain {

  private FakeEvaluatorMain() {}

  public static void main(String[] args) throws Exception {
    String mode = args[0];
    DataOutputStream out =
        new DataOutputStream(new BufferedOutputStream(new FileOutputStream(FileDescriptor.out)));
    DataInputStream in =
        new DataInputStream(new BufferedInputStream(new FileInputStream(FileDescriptor.in)));
    if (mode.equals("env-check")) {
      Map<String, String> env = System.getenv();
      if (!env.keySet().equals(Set.of("FUZEGATE_TEST_MARKER"))) {
        System.exit(7);
      }
    }
    Digest schema =
        mode.equals("wrong-schema") ? new Digest("sha256:" + "0".repeat(64)) : CedarSchema.DIGEST;
    EvaluatorProtocol.write(out, Response.ready(schema).toBytes());
    while (true) {
      Optional<byte[]> frame = EvaluatorProtocol.read(in, EvaluatorProtocol.MAX_REQUEST_BYTES);
      if (frame.isEmpty()) {
        return;
      }
      Request request = Request.parse(frame.get());
      if (request.type() == RequestType.LOAD) {
        EvaluatorProtocol.write(out, Response.loaded(request.seq()).toBytes());
        continue;
      }
      switch (mode) {
        case "hang" -> Thread.sleep(600_000);
        case "crash" -> System.exit(9);
        case "garbage" -> {
          byte[] junk = "{\"protocol\":\"x\"}".getBytes(StandardCharsets.UTF_8);
          EvaluatorProtocol.write(out, junk);
        }
        case "wrong-seq" ->
            EvaluatorProtocol.write(
                out, Response.decision(request.seq() + 1, Verdict.ALLOW, Set.of()).toBytes());
        case "oversized" -> {
          out.writeInt(EvaluatorProtocol.MAX_RESPONSE_BYTES + 1);
          out.flush();
          Thread.sleep(600_000);
        }
        default ->
            EvaluatorProtocol.write(
                out, Response.decision(request.seq(), Verdict.ALLOW, Set.of()).toBytes());
      }
    }
  }
}
