package dev.fuzegate.testing.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** TEST-ONLY evidence archive behaviour, in disposable directories only. */
class EvidenceArchiveTest {
  @TempDir Path root;

  private static byte[] utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  @Test
  @Tag("AT-EVID-01")
  void repeatedRunsAndAttemptsRetainEveryOutput() throws IOException {
    EvidenceArchive first = EvidenceArchive.open(root, "campaign", "run-1", "case");
    first.write("trust.json", utf8("one"));
    first.complete();
    EvidenceArchive second = EvidenceArchive.open(root, "campaign", "run-2", "case");
    second.write("trust.json", utf8("two"));
    second.complete();
    EvidenceArchive retry = EvidenceArchive.open(root, "campaign", "run-1", "case");
    retry.write("trust.json", utf8("three"));
    retry.complete();

    assertThat(retry.directory()).isNotEqualTo(first.directory());
    assertThat(retry.directory().getFileName()).hasToString("attempt-2");
    assertThat(Files.readString(first.directory().resolve("trust.json"))).isEqualTo("one");
    assertThat(Files.readString(second.directory().resolve("trust.json"))).isEqualTo("two");
    assertThat(Files.readString(retry.directory().resolve("trust.json"))).isEqualTo("three");
    for (EvidenceArchive a : new EvidenceArchive[] {first, second, retry}) {
      assertThat(EvidenceArchive.verify(a.directory()).intact()).isTrue();
    }
  }

  @Test
  @Tag("AT-EVID-02")
  void collisionsFailWithoutChangingPriorBytes() throws IOException {
    Path squatted = root.resolve("campaign/run/case/attempt-1");
    Files.createDirectories(squatted);
    Files.writeString(squatted.resolve("trust.json"), "prior");

    EvidenceArchive a = EvidenceArchive.open(root, "campaign", "run", "case");
    assertThat(a.directory()).isEqualTo(root.resolve("campaign/run/case/attempt-2"));
    a.write("export/segment.json", utf8("first"));
    assertThatThrownBy(() -> a.write("export/segment.json", utf8("second")))
        .isInstanceOf(FileAlreadyExistsException.class);
    assertThatThrownBy(() -> a.write("../attempt-1/trust.json", utf8("escape")))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> a.write(EvidenceArchive.MANIFEST, utf8("{}")))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> EvidenceArchive.open(root, "../up", "run", "case"))
        .isInstanceOf(IllegalArgumentException.class);

    assertThat(Files.readString(squatted.resolve("trust.json"))).isEqualTo("prior");
    assertThat(Files.readString(a.directory().resolve("export/segment.json"))).isEqualTo("first");
  }

  @Test
  @Tag("AT-EVID-03")
  void partialAndUnsealedAttemptsAreReportedHonestly() throws IOException {
    EvidenceArchive interrupted = EvidenceArchive.open(root, "c", "r", "interrupted");
    interrupted.write("witness-state.json", utf8("w"));
    // No seal: the JVM stopped before completion.
    EvidenceArchive.Verification unsealed = EvidenceArchive.verify(interrupted.directory());
    assertThat(unsealed.status()).isEqualTo("NO_MANIFEST");
    assertThat(unsealed.intact()).isFalse();
    assertThat(unsealed.unlisted()).containsExactly("witness-state.json");

    EvidenceArchive failed = EvidenceArchive.open(root, "c", "r", "failed");
    failed.write("witness-state.json", utf8("w"));
    failed.partial("assertion failed before export");
    assertThat(EvidenceArchive.verify(failed.directory()).status()).isEqualTo("PARTIAL");
    assertThatThrownBy(() -> failed.write("late.json", utf8("x")))
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(failed::complete).isInstanceOf(IllegalStateException.class);
  }

  @Test
  @Tag("AT-EVID-10")
  void scopesSealWithTheActualOutcomeAndLeaveUnscopedOrOwnerSealedAttemptsAlone()
      throws IOException {
    String passed = "scope-pass-" + root.getFileName();
    EvidenceArchive.enterScope(passed);
    EvidenceArchive ok = EvidenceArchive.openFromSystemProperties(root, "passing-test");
    ok.write("evidence.json", utf8("{}"));
    EvidenceArchive owned = EvidenceArchive.openFromSystemProperties(root, "owner-sealed");
    owned.write("evidence.json", utf8("{}"));
    owned.partial("owner decided");
    assertThat(EvidenceArchive.exitScope(passed, null)).containsExactly(ok.directory());
    assertThat(EvidenceArchive.verify(ok.directory()).status()).isEqualTo("COMPLETE");
    assertThat(EvidenceArchive.verify(owned.directory()).status()).isEqualTo("PARTIAL");

    String failed = "scope-fail-" + root.getFileName();
    EvidenceArchive.enterScope(failed);
    EvidenceArchive bad = EvidenceArchive.openFromSystemProperties(root, "failing-test");
    bad.write("evidence.json", utf8("{}"));
    EvidenceArchive.exitScope(failed, new AssertionError("expected 1 but was 2"));
    EvidenceArchive.Verification v = EvidenceArchive.verify(bad.directory());
    assertThat(v.status()).isEqualTo("PARTIAL");
    assertThat(v.intact()).isTrue();
    assertThat(Files.readString(bad.directory().resolve(EvidenceArchive.MANIFEST)))
        .contains("test failed: java.lang.AssertionError: expected 1 but was 2");

    // Opened outside any scope (or the JVM died before the scope ended): no manifest, visibly so.
    EvidenceArchive orphan = EvidenceArchive.openFromSystemProperties(root, "no-scope");
    orphan.write("evidence.json", utf8("{}"));
    assertThat(EvidenceArchive.verify(orphan.directory()).status()).isEqualTo("NO_MANIFEST");
    assertThat(orphan.sealed()).isFalse();
  }

  @Test
  @Tag("AT-EVID-04")
  void manifestParsesAndDetectsMissingChangedAndUnlistedFiles() throws IOException {
    EvidenceArchive a = EvidenceArchive.open(root, "c", "r", "case");
    a.write("trust.json", utf8("trust"));
    a.write("export/segment.json", utf8("segment"));
    a.complete();
    assertThat(EvidenceArchive.verify(a.directory()).intact()).isTrue();

    Files.writeString(a.directory().resolve("trust.json"), "tampered");
    Files.delete(a.directory().resolve("export/segment.json"));
    Files.writeString(a.directory().resolve("extra.json"), "added");
    EvidenceArchive.Verification v = EvidenceArchive.verify(a.directory());
    assertThat(v.status()).isEqualTo("COMPLETE");
    assertThat(v.intact()).isFalse();
    assertThat(v.changed()).containsExactly("trust.json");
    assertThat(v.missing()).containsExactly("export/segment.json");
    assertThat(v.unlisted()).containsExactly("extra.json");
  }
}
