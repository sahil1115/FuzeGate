package dev.fuzegate.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.VerifyCli;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The witness, the write-once destination double, the local key provider and the verifier CLI as a
 * separate process.
 */
class EvidenceComponentsTest {

  @TempDir Path tmp;

  @Test
  @Tag("AT-EVID-03")
  @Tag("ADV-15")
  void theWitnessRefusesForksGapsAndUntrustedSignersAndSurvivesARestart() {
    Rig rig = new Rig(tmp);
    Chains.Stream task = Chains.standardTask();
    SegmentBuilder.Built first =
        SegmentBuilder.build(
            task.records, 1, 5, Optional.empty(), rig.basis, List.of(), rig.k1, Rig.T0);
    assertThat(rig.witness.cosign(first.checkpoint(), first.signature()).status())
        .isEqualTo("COSIGNED");
    assertThat(rig.witness.cosign(first.checkpoint(), first.signature()).status())
        .isEqualTo("ALREADY_COSIGNED");
    // Another checkpoint for the same position: a fork.
    SegmentBuilder.Built other =
        SegmentBuilder.build(
            task.records,
            1,
            5,
            Optional.empty(),
            rig.basis,
            List.of(),
            rig.k1,
            Rig.T0.plusSeconds(1));
    assertThat(rig.witness.cosign(other.checkpoint(), other.signature()).status())
        .isEqualTo("FORK_DETECTED");
    // A gap: checkpoint 2 that does not continue checkpoint 1.
    SegmentBuilder.Built skipping =
        SegmentBuilder.build(
            task.records,
            7,
            11,
            Optional.of(new SegmentBuilder.Previous(1, first.digest())),
            rig.basis,
            List.of(),
            rig.k1,
            Rig.T0.plusSeconds(2));
    assertThat(rig.witness.cosign(skipping.checkpoint(), skipping.signature()).status())
        .isEqualTo("NOT_CONTIGUOUS");
    // Signed by an unpinned key, or by the witness's own key (wrong role).
    CheckpointSigner stranger = CheckpointSigner.generate("fg-evidence-k1");
    SegmentBuilder.Built unsigned =
        SegmentBuilder.build(
            task.records,
            6,
            11,
            Optional.of(new SegmentBuilder.Previous(1, first.digest())),
            rig.basis,
            List.of(),
            stranger,
            Rig.T0.plusSeconds(3));
    assertThat(rig.witness.cosign(unsigned.checkpoint(), unsigned.signature()).status())
        .isEqualTo("SIGNATURE_INVALID");
    SegmentBuilder.Built byWitness =
        SegmentBuilder.build(
            task.records,
            6,
            11,
            Optional.of(new SegmentBuilder.Previous(1, first.digest())),
            rig.basis,
            List.of(),
            rig.w1,
            Rig.T0.plusSeconds(3));
    assertThat(rig.witness.cosign(byWitness.checkpoint(), byWitness.signature()).status())
        .isEqualTo("SIGNER_UNTRUSTED");
    // After a restart the witness still knows what it cosigned.
    EvidenceWitness restarted =
        new EvidenceWitness(
            "witness-a",
            rig.w1,
            Map.of(Chains.TENANT, rig.trust),
            tmp.resolve("witness"),
            rig.clock);
    assertThat(restarted.cosign(other.checkpoint(), other.signature()).status())
        .isEqualTo("FORK_DETECTED");
    SegmentBuilder.Built second =
        SegmentBuilder.build(
            task.records,
            6,
            11,
            Optional.of(new SegmentBuilder.Previous(1, first.digest())),
            rig.basis,
            List.of(),
            rig.k1,
            Rig.T0.plusSeconds(4));
    assertThat(restarted.cosign(second.checkpoint(), second.signature()).status())
        .isEqualTo("COSIGNED");
    assertThat(new String(restarted.state(Chains.TENANT), StandardCharsets.UTF_8))
        .contains("\"checkpoint_seq\":2")
        .contains("\"witness_log_seq\":2");
  }

  @Test
  @Tag("AT-EVID-05")
  void theWriteOnceDestinationNeverOverwritesOrShortensRetentionAndSaysWhatItIs() {
    Rig.TestClock clock = new Rig.TestClock();
    LocalWriteOnceSink sink =
        new LocalWriteOnceSink(tmp.resolve("sink"), Duration.ofDays(2555), clock);
    java.time.Instant retain = clock.instant().plus(Duration.ofDays(2555));
    byte[] a = "a".getBytes(StandardCharsets.UTF_8);
    assertThat(sink.putIfAbsent("streams/TASK/t1/segment-0000000001.json", a, retain))
        .isEqualTo(EvidenceSink.Put.WRITTEN);
    assertThat(sink.putIfAbsent("streams/TASK/t1/segment-0000000001.json", a, retain))
        .isEqualTo(EvidenceSink.Put.ALREADY_PRESENT);
    assertThatThrownBy(
            () ->
                sink.putIfAbsent(
                    "streams/TASK/t1/segment-0000000001.json",
                    "b".getBytes(StandardCharsets.UTF_8),
                    retain))
        .isInstanceOf(EvidenceSink.Conflict.class);
    assertThatThrownBy(
            () -> sink.putIfAbsent("x/y.json", a, clock.instant().plus(Duration.ofDays(30))))
        .hasMessageContaining("retention shorter");
    for (String bad : List.of("../escape.json", "/abs.json", ".retention/x.until", "a/../../b")) {
      assertThatThrownBy(() -> sink.putIfAbsent(bad, a, retain))
          .isInstanceOf(IllegalArgumentException.class);
    }
    RetentionCheck.Result check =
        RetentionCheck.verify(sink, Duration.ofDays(2555), clock.instant());
    assertThat(check.passed()).isTrue();
    assertThat(check.objects()).isEqualTo(1);
    assertThat(check.assurance()).isEqualTo("LOCAL_TEST_DOUBLE_NOT_WORM");
    assertThat(check.providerVerified()).isFalse();
    // No delete, overwrite or retention-change operation exists on the interface at all.
    assertThat(List.of(EvidenceSink.class.getMethods()).stream().map(m -> m.getName()).toList())
        .containsExactlyInAnyOrder("putIfAbsent", "read", "retainUntil", "list", "assurance");
  }

  @Test
  @Tag("AT-EVID-05")
  void aDestroyedPayloadKeyIsNeverRecreatedAndReleasesAreCounted() {
    LocalPayloadKeyProvider keys = new LocalPayloadKeyProvider(tmp.resolve("keys"));
    String ref = PayloadSealer.keyRef(Chains.TENANT, Chains.OBJECTIVE_DIGEST);
    byte[] key = keys.keyFor(Chains.TENANT, ref);
    assertThat(keys.keyFor(Chains.TENANT, ref)).isEqualTo(key);
    byte[] sealed =
        PayloadSealer.seal(
            Chains.TENANT, "TASK_OBJECTIVE", Chains.OBJECTIVE_DIGEST, ref, key, Chains.OBJECTIVE);
    assertThat(new String(sealed, StandardCharsets.UTF_8))
        .doesNotContain(Chains.CONTRACT.objective());
    assertThat(CanonicalJson.string(keys.release(Chains.TENANT, List.of(ref)))).contains(ref);
    assertThat(keys.releases(Chains.TENANT, ref)).isEqualTo(1);
    assertThat(keys.destroy(Chains.TENANT, ref)).isTrue();
    assertThat(keys.find(Chains.TENANT, ref)).isEmpty();
    assertThatThrownBy(() -> keys.keyFor(Chains.TENANT, ref))
        .isInstanceOf(PayloadKeyProvider.Destroyed.class);
    assertThat(CanonicalJson.string(keys.release(Chains.TENANT, List.of(ref)))).doesNotContain(ref);
    assertThat(keys.assurance()).isEqualTo("LOCAL_FILE_KEYS_DEV_ONLY_NOT_MEDIA_ERASURE");
    // The ciphertext is bound to its identity: under another reference it does not open.
    assertThat(
            Crypto.open(
                key,
                new byte[12],
                new byte[32],
                Crypto.sealAad(Chains.TENANT, "TASK_OBJECTIVE", Chains.OBJECTIVE_DIGEST, ref)))
        .isEmpty();
  }

  @Test
  @Tag("AT-EVID-03")
  @Tag("AT-EVID-04")
  @Tag("GNG-10")
  void theVerifierCliRunsAsASeparateProcessWithHonestExitCodes() throws Exception {
    Rig rig = new Rig(tmp);
    Chains.Stream task = Chains.standardTask();
    Path export = rig.export("cli", task, Rig.ALL, 5, 11);
    Path trust = tmp.resolve("trust.json");
    Path state = tmp.resolve("witness-state.json");
    Files.write(trust, rig.trustBytes);
    Files.write(state, rig.witnessState());
    List<String> base =
        List.of(
            "--export",
            export.toString(),
            "--trust-root",
            trust.toString(),
            "--now",
            "2026-09-29T11:00:00Z");

    assertThat(process(base, "--trust-root-sha256", rig.pin, "--witness-state", state.toString()))
        .isZero();
    assertThat(process(base, "--trust-root-sha256", rig.pin)).isEqualTo(2);
    assertThat(process(base, "--trust-root-sha256", "0".repeat(64))).isEqualTo(3);
    assertThat(process(base)).isEqualTo(3);
    Rig.tamper(export, task, 2, s -> s.replace("exec-1", "exec-2"));
    assertThat(process(base, "--trust-root-sha256", rig.pin, "--witness-state", state.toString()))
        .isEqualTo(1);

    // In-process too: the report goes to standard output only.
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    int code =
        VerifyCli.run(
            new String[] {
              "--export",
              export.toString(),
              "--trust-root",
              trust.toString(),
              "--trust-root-sha256",
              rig.pin
            },
            new PrintStream(out, true, StandardCharsets.UTF_8),
            new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
    assertThat(code).isEqualTo(1);
    assertThat(out.toString(StandardCharsets.UTF_8)).contains("\"verdict\"").contains("FAILED");
  }

  private int process(List<String> base, String... more) throws Exception {
    List<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    command.add("-cp");
    command.add(System.getProperty("java.class.path"));
    command.add("dev.fuzegate.verifier.VerifyCli");
    command.addAll(base);
    command.addAll(List.of(more));
    Process p =
        new ProcessBuilder(command)
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start();
    assertThat(p.waitFor(60, TimeUnit.SECONDS)).isTrue();
    return p.exitValue();
  }
}
