package dev.fuzegate.policy;

import static dev.fuzegate.policy.PolicyTestKit.ACME;
import static dev.fuzegate.policy.PolicyTestKit.GLOBEX;
import static dev.fuzegate.policy.PolicyTestKit.T0;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.BundleRejectedException;
import dev.fuzegate.policy.bundle.BundleRejection;
import dev.fuzegate.policy.bundle.BundleSigning;
import dev.fuzegate.policy.bundle.BundleTrust;
import dev.fuzegate.policy.bundle.BundleVerifier;
import dev.fuzegate.policy.bundle.KeyRole;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyActivation;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.PolicyEffect;
import dev.fuzegate.policy.bundle.SignedPolicyBundle;
import dev.fuzegate.policy.bundle.VerifiedBundle;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import net.jqwik.api.constraints.Size;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint B1: signed policy bundles, key rotation and anti-rollback (ADR-0009, INV-03, FS-01).
 *
 * <ul>
 *   <li>no mutation of a signed bundle file verifies as a different bundle;
 *   <li>key rotation as an exhaustive table: a bundle verifies only when every signature is by a
 *       pinned, unexpired key scoped to the bundle's tenant, with at least one author signature;
 *   <li>activation over random sequences of offered files: the recorded revision never decreases, a
 *       revision is never recorded with two digests, an older revision never becomes active, and
 *       what is active is always the recorded bundle and was offered in that refresh.
 * </ul>
 */
@Tag("AT-ROOT-02")
@Tag("INV-03")
@Tag("FS-01")
class BundleTrustPropertiesTest {

  private static final KeyPair AUTHOR = BundleSigning.generate();
  private static final KeyPair REVIEWER = BundleSigning.generate();
  private static final KeyPair NEW_AUTHOR = BundleSigning.generate();
  private static final KeyPair STRANGER = BundleSigning.generate();

  private static final BundleTrust TRUST =
      BundleTrust.of(
          List.of(
              PolicyTestKit.pinned("pb-author-1", KeyRole.AUTHOR, AUTHOR),
              PolicyTestKit.pinned("pb-reviewer-1", KeyRole.REVIEWER, REVIEWER)));

  private static SignedPolicyBundle reviewed(PolicyBundle bundle) {
    return new SignedPolicyBundle(
        bundle,
        List.of(
            new SignedPolicyBundle.Signature(
                "pb-author-1", BundleSigning.sign(bundle, AUTHOR.getPrivate())),
            new SignedPolicyBundle.Signature(
                "pb-reviewer-1", BundleSigning.sign(bundle, REVIEWER.getPrivate()))));
  }

  private static final SignedPolicyBundle SIGNED = reviewed(PolicyTestKit.baseline(1));
  private static final byte[] FILE = SIGNED.toBytes();
  private static final Digest DIGEST = SIGNED.bundle().digest();

  /**
   * Flipping, replacing or removing bytes anywhere in a signed file either fails verification or
   * yields exactly the signed bundle (for example a change the canonical parser normalizes away is
   * refused too); it never yields another verified bundle.
   */
  @Property(tries = 1500, seed = "20260925501")
  void noMutationOfASignedFileVerifiesAsADifferentBundle(
      @ForAll @Size(min = 1, max = 4) List<@IntRange(min = 0, max = 1_000_000) Integer> positions,
      @ForAll @Size(min = 4, max = 4) List<@IntRange(min = 0, max = 255) Integer> values,
      @ForAll boolean truncate) {
    byte[] mutated = FILE.clone();
    for (int i = 0; i < positions.size(); i++) {
      mutated[positions.get(i) % mutated.length] = (byte) (int) values.get(i);
    }
    if (truncate) {
      mutated = java.util.Arrays.copyOf(mutated, positions.get(0) % mutated.length);
    }
    byte[] input = mutated;
    Throwable thrown = catchThrowable(() -> new BundleVerifier(TRUST).verify(input, T0));
    if (thrown == null) {
      VerifiedBundle v = new BundleVerifier(TRUST).verify(input, T0);
      assertThat(v.digest()).isEqualTo(DIGEST);
    } else {
      assertThat(thrown).isInstanceOf(BundleRejectedException.class);
    }
  }

  // ------------------------------------------------------------------------------ rotation

  /** A signer in the rotation table. */
  enum Signer {
    OLD_AUTHOR,
    NEW_AUTHOR,
    REVIEWER,
    STRANGER_AS_NEW_AUTHOR
  }

  @Test
  void keyRotationIsDecidedByPinnedKeysExpiryAndTenantScopeOnly() {
    Instant oldExpiry = T0.plus(Duration.ofDays(1));
    PolicyBundle bundle =
        PilotBaseline.bundle(ACME, Environment.SANDBOX, 1, T0, Duration.ofDays(7));
    int rows = 0;
    for (boolean newScopedToAcme : new boolean[] {true, false}) {
      BundleTrust trust =
          BundleTrust.of(
              List.of(
                  new BundleTrust.PinnedKey(
                      "pb-author-1", KeyRole.AUTHOR, AUTHOR.getPublic(), oldExpiry, List.of(ACME)),
                  new BundleTrust.PinnedKey(
                      "pb-author-2",
                      KeyRole.AUTHOR,
                      NEW_AUTHOR.getPublic(),
                      T0.plus(Duration.ofDays(30)),
                      List.of(newScopedToAcme ? ACME : GLOBEX)),
                  new BundleTrust.PinnedKey(
                      "pb-reviewer-1",
                      KeyRole.REVIEWER,
                      REVIEWER.getPublic(),
                      T0.plus(Duration.ofDays(30)),
                      List.of(ACME, GLOBEX))));
      for (Instant now :
          List.of(T0, oldExpiry.minusMillis(1), oldExpiry, T0.plus(Duration.ofDays(2)))) {
        for (int mask = 1; mask < 16; mask++) {
          rows++;
          List<SignedPolicyBundle.Signature> signatures = new ArrayList<>();
          List<BundleRejection> faults = new ArrayList<>();
          boolean author = false;
          boolean reviewer = false;
          Signer[] signers = Signer.values();
          for (int bit = 0; bit < signers.length; bit++) {
            if ((mask & (1 << bit)) == 0) {
              continue;
            }
            Signer s = signers[bit];
            switch (s) {
              case OLD_AUTHOR -> {
                signatures.add(sig("pb-author-1", bundle, AUTHOR));
                if (!now.isBefore(oldExpiry)) {
                  faults.add(BundleRejection.KEY_EXPIRED);
                } else {
                  author = true;
                }
              }
              case NEW_AUTHOR -> {
                signatures.add(sig("pb-author-2", bundle, NEW_AUTHOR));
                if (!newScopedToAcme) {
                  faults.add(BundleRejection.KEY_NOT_SCOPED);
                } else {
                  author = true;
                }
              }
              case REVIEWER -> {
                signatures.add(sig("pb-reviewer-1", bundle, REVIEWER));
                reviewer = true;
              }
              case STRANGER_AS_NEW_AUTHOR -> {
                signatures.add(sig("pb-author-2", bundle, STRANGER));
                faults.add(
                    newScopedToAcme
                        ? BundleRejection.BAD_SIGNATURE
                        : BundleRejection.KEY_NOT_SCOPED);
              }
            }
          }
          if (faults.isEmpty() && !author) {
            faults.add(BundleRejection.NOT_AUTHOR_SIGNED);
          }
          SignedPolicyBundle signed;
          try {
            signed = new SignedPolicyBundle(bundle, signatures);
          } catch (RuntimeException duplicateKeyIds) {
            continue; // one key id may sign once: a file with two pb-author-2 entries is refused
          }
          Throwable thrown = catchThrowable(() -> new BundleVerifier(trust).verify(signed, now));
          String row = "mask " + mask + " at " + now + " newScopedToAcme=" + newScopedToAcme;
          if (faults.isEmpty()) {
            assertThat(thrown).as(row).isNull();
            assertThat(new BundleVerifier(trust).verify(signed, now).reviewed())
                .as(row)
                .isEqualTo(reviewer);
          } else {
            assertThat(thrown).as(row).isInstanceOf(BundleRejectedException.class);
            if (faults.size() == 1) {
              assertThat(((BundleRejectedException) thrown).reason())
                  .as(row)
                  .isEqualTo(faults.get(0));
            }
          }
        }
      }
    }
    assertThat(rows).isEqualTo(2 * 4 * 15);
  }

  private static SignedPolicyBundle.Signature sig(String keyId, PolicyBundle b, KeyPair key) {
    return new SignedPolicyBundle.Signature(keyId, BundleSigning.sign(b, key.getPrivate()));
  }

  // ------------------------------------------------------------------------ anti-rollback

  private static final BundlePolicy NARROWING =
      new BundlePolicy(
          "b1-forbid-large-refunds",
          PolicyEffect.FORBID,
          "forbid (principal, action == FuzeGate::Action::\"refund.create\", resource)"
              + " when { context has amount_minor && context.amount_minor > 5000 };");

  /** Revisions 1..5, each in two materially different variants (so two digests per revision). */
  private static final List<byte[]> POOL = new ArrayList<>();

  private static final Map<Digest, Long> REVISION_OF = new HashMap<>();

  static {
    for (long revision = 1; revision <= 5; revision++) {
      for (boolean narrowed : new boolean[] {false, true}) {
        PolicyBundle base =
            PilotBaseline.bundle(ACME, Environment.SANDBOX, revision, T0, Duration.ofDays(7));
        List<BundlePolicy> policies = new ArrayList<>(PilotBaseline.POLICIES);
        if (narrowed) {
          policies.add(NARROWING);
        }
        PolicyBundle b =
            new PolicyBundle(
                base.bundleId() + (narrowed ? "-n" : ""),
                ACME,
                Environment.SANDBOX,
                revision,
                base.schemaDigest(),
                base.issuedAt(),
                base.notBefore(),
                base.expiresAt(),
                policies,
                PilotBaseline.OBLIGATIONS);
        POOL.add(reviewed(b).toBytes());
        REVISION_OF.put(b.digest(), revision);
      }
    }
  }

  @Provide
  Arbitrary<List<Set<Integer>>> offerings() {
    return Arbitraries.integers()
        .between(0, POOL.size() - 1)
        .set()
        .ofMaxSize(5)
        .list()
        .ofMinSize(1)
        .ofMaxSize(8);
  }

  @Property(tries = 300, seed = "20260925502")
  void theActiveRevisionNeverRollsBackOrEquivocates(@ForAll("offerings") List<Set<Integer>> steps) {
    PolicyTestKit.MutableClock clock = new PolicyTestKit.MutableClock(T0);
    PolicyTestKit.MemoryLedger ledger = new PolicyTestKit.MemoryLedger(clock);
    PolicyActivation activation =
        new PolicyActivation(
            new BundleVerifier(TRUST),
            ledger,
            new PolicyTestKit.InProcessEvaluator(),
            Duration.ZERO,
            clock);
    long recorded = 0;
    Map<Long, Set<Digest>> recordedDigests = new HashMap<>();
    for (Set<Integer> step : steps) {
      List<byte[]> files = step.stream().map(POOL::get).toList();
      Set<Digest> offered = new HashSet<>();
      long maxOffered = 0;
      for (byte[] f : files) {
        Digest d = SignedPolicyBundle.parse(f).bundle().digest();
        offered.add(d);
        maxOffered = Math.max(maxOffered, REVISION_OF.get(d));
      }
      activation.refresh(files);
      long now =
          ledger
              .current(ACME, Environment.SANDBOX)
              .map(PolicyActivation.Activation::revision)
              .orElse(0L);
      assertThat(now).as("recorded revision never decreases").isGreaterThanOrEqualTo(recorded);
      assertThat(now)
          .as("the newest offered revision is recorded")
          .isEqualTo(Math.max(recorded, maxOffered));
      recorded = now;
      for (PolicyActivation.Activation a : ledger.activations) {
        recordedDigests.computeIfAbsent(a.revision(), r -> new HashSet<>()).add(a.digest());
      }
      assertThat(recordedDigests.values())
          .as("one digest per revision")
          .allSatisfy(s -> assertThat(s).hasSize(1));
      var active = activation.active(ACME, Environment.SANDBOX);
      if (active.isPresent()) {
        Digest d = active.get().verified().digest();
        assertThat(d).isEqualTo(ledger.current(ACME, Environment.SANDBOX).orElseThrow().digest());
        assertThat(offered).contains(d);
        assertThat(REVISION_OF.get(d)).isEqualTo(recorded);
      }
    }
  }

  /** The trust file carries public keys only, and a tenant outside every key's scope is refused. */
  @Test
  void aBundleForATenantNoKeyIsScopedToIsRefused() {
    PolicyBundle other =
        PilotBaseline.bundle(
            new TenantId("tenant-initech"), Environment.SANDBOX, 1, T0, Duration.ofDays(7));
    Throwable thrown = catchThrowable(() -> new BundleVerifier(TRUST).verify(reviewed(other), T0));
    assertThat(thrown).isInstanceOf(BundleRejectedException.class);
    assertThat(((BundleRejectedException) thrown).reason())
        .isEqualTo(BundleRejection.KEY_NOT_SCOPED);
  }
}
