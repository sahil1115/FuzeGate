package dev.fuzegate.supervisor.kill;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * D-G3-03b derivation vectors. The expected ids were computed independently with Python's hashlib
 * and base64 (RFC 4648) from the same specification, not with this code.
 */
@Tag("AT-K3-V")
class OperatorKillIdsTest {

  private static final String ISS = "https://operators.example.test";
  private static final String REQUEST = "POST:/v1/admin/kills";

  @Test
  @Tag("AT-K3-V1")
  void tenantAndRunKillsMatchTheIndependentVectors() {
    String body = "sha256:" + "0".repeat(64);
    assertThat(
            OperatorKillIds.derive(
                ISS, "jti-0001-aaaaaaaaaaaaaaaa", REQUEST, body, "tenant-acme", Optional.empty()))
        .isEqualTo("kill-oqdgdnnsttxuisueetzxgpb6uqzdmzep");
    assertThat(
            OperatorKillIds.derive(
                ISS,
                "jti-0001-aaaaaaaaaaaaaaaa",
                REQUEST,
                body,
                "tenant-acme",
                Optional.of("run-a-1")))
        .isEqualTo("kill-4uv2immblmbzsdyk2j53tndotwfl4lyh");
    assertThat(
            OperatorKillIds.derive(
                ISS,
                "jti-0002-bbbbbbbbbbbbbbbb",
                REQUEST,
                "sha256:" + "f".repeat(64),
                "tenant-ünïcode",
                Optional.empty()))
        .as("UTF-8 lengths, not character counts")
        .isEqualTo("kill-ir2f4x4jjbgrjoylyd4mszerxpf5tt3z");
  }

  @Test
  @Tag("AT-K3-V2")
  void lengthPrefixesSeparateFieldBoundaries() {
    String a = OperatorKillIds.derive("ab", "c", "POST:/x", "d", "t", Optional.empty());
    String b = OperatorKillIds.derive("a", "bc", "POST:/x", "d", "t", Optional.empty());
    assertThat(a).isEqualTo("kill-yaxh3pk7cen3tyljhkt7vilz7adr3mwz");
    assertThat(b).isEqualTo("kill-2icby6ldrh35glov6g3btcuayefnlwf5");
    assertThat(a).isNotEqualTo(b);
  }

  @Test
  @Tag("AT-K3-V3")
  void derivedIdsHaveTheirOwnShapeAndNeverLookLikeInternalIds() {
    String id =
        OperatorKillIds.derive(ISS, "jti", REQUEST, "sha256:x", "tenant-acme", Optional.empty());
    assertThat(id).hasSize(37).matches(OperatorKillIds.FORMAT);
    assertThat(id).matches("^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$");
    String internal = "kill-" + java.util.UUID.randomUUID();
    assertThat(internal).doesNotMatch(OperatorKillIds.FORMAT.pattern());
    assertThat(OperatorKillIds.base32(new byte[5])).isEqualTo("aaaaaaaa");
    assertThat(
            OperatorKillIds.base32(
                new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}))
        .isEqualTo("77777777");
  }
}
