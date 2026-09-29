package dev.fuzegate.contracts.action;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.CanonicalJson;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("INV-06")
@Tag("AT-APPR-03")
class D1ReplyBindingDigestTest {
  private static MutableStateBinding state(String binding) {
    var base = SampleContracts.envelope().state();
    return new MutableStateBinding(
        base.resourceVersions(),
        base.policy(),
        base.riskRevision(),
        base.killGeneration(),
        base.taskLifecycleGeneration(),
        Optional.of(new Digest("sha256:" + binding.repeat(64))));
  }

  private static ApprovalEnvelope approval(String binding) {
    var base = SampleContracts.envelope();
    return new ApprovalEnvelope(
        base.actionId(),
        base.actionDigest(),
        base.identity(),
        base.task(),
        state(binding),
        base.maxEffect(),
        base.executor(),
        base.tier());
  }

  private static ExecutionEnvelope execution(String binding) {
    var base = SampleContracts.executionEnvelope();
    return new ExecutionEnvelope(
        base.actionId(),
        base.actionDigest(),
        base.tenant(),
        base.task(),
        state(binding),
        base.executor(),
        base.reservation(),
        base.grant(),
        base.approvalEnvelopeDigest(),
        base.providerIdempotencyKey(),
        base.notAfter());
  }

  @Test
  void changingOrOmittingTheReplyBindingChangesBothEnvelopeDigests() {
    var approved = approval("1");
    var committed = execution("1");
    assertThat(approved.digest())
        .isNotEqualTo(approval("2").digest())
        .isNotEqualTo(SampleContracts.envelope().digest());
    assertThat(committed.digest())
        .isNotEqualTo(execution("2").digest())
        .isNotEqualTo(SampleContracts.executionEnvelope().digest());
    assertThat(approved.digest())
        .isEqualTo(Digests.of(DigestDomain.REPLY_APPROVAL_ENVELOPE, approved.toJson()));
    assertThat(committed.digest())
        .isEqualTo(Digests.of(DigestDomain.REPLY_EXECUTION_ENVELOPE, committed.toJson()));
    assertThat(
            Contracts.parseTrusted(
                CanonicalJson.bytes(approved.toJson()),
                ApprovalEnvelope.SCHEMA,
                ApprovalEnvelope::fromFields))
        .isEqualTo(approved);
    assertThat(
            Contracts.parseTrusted(
                CanonicalJson.bytes(committed.toJson()),
                ExecutionEnvelope.SCHEMA,
                ExecutionEnvelope::fromFields))
        .isEqualTo(committed);
    assertThat(SampleContracts.envelope().digest())
        .isEqualTo(Digests.of(DigestDomain.APPROVAL_ENVELOPE, SampleContracts.envelope().toJson()));
    assertThat(SampleContracts.executionEnvelope().digest())
        .isEqualTo(
            Digests.of(
                DigestDomain.EXECUTION_ENVELOPE, SampleContracts.executionEnvelope().toJson()));
  }
}
