package dev.fuzegate.contracts.action;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.FixturePaths;
import dev.fuzegate.contracts.GoldenDigests;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.task.TaskContract;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Shared fixtures (contracts/fixtures/v1): every valid proposal parses, round-trips and matches its
 * golden digest; every invalid case fails with its declared stable code; equivalent inputs share a
 * digest. AT-CANON-01..06, ADV-09, ADV-13 (parser part), TINV-05 (task_ref is only a hint).
 */
@Tag("AT-CANON-02")
@Tag("AT-CANON-05")
@Tag("ADV-09")
@Tag("ADV-13")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ActionProposalFixturesTest {

  private static final Path ROOT = FixturePaths.fixtures().resolve("action-proposal");

  private final Map<String, String> computed = new TreeMap<>();

  static Stream<Path> validFixtures() throws IOException {
    try (Stream<Path> files = Files.list(ROOT.resolve("valid"))) {
      return files.sorted().toList().stream();
    }
  }

  @ParameterizedTest
  @MethodSource("validFixtures")
  void validProposalsParseAndRoundTrip(Path file) {
    byte[] bytes = FixturePaths.read(file);
    ActionProposal proposal = ActionProposal.parse(bytes);
    byte[] canonical = CanonicalJson.bytes(proposal.toJson());
    assertThat(ActionProposal.parse(canonical)).isEqualTo(proposal);
    assertThat(CanonicalJson.bytes(ActionProposal.parse(canonical).toJson())).isEqualTo(canonical);
    // The fixture's own canonical form equals the model's canonical form (no silent rewriting).
    assertThat(
            CanonicalJson.bytes(StrictJsonParser.parseObject(bytes, ParseLimits.UNTRUSTED_INPUT)))
        .isEqualTo(canonical);
  }

  @Test
  void validProposalsMatchGoldenRequestDigests() throws IOException {
    Map<String, String> golden = GoldenDigests.read();
    List<String> mismatches = new ArrayList<>();
    for (Path file : validFixtures().toList()) {
      String key = "action-proposal/valid/" + file.getFileName() + "#request_digest";
      String digest = ActionProposal.parse(FixturePaths.read(file)).requestDigest().value();
      computed.put(key, digest);
      if (!GoldenDigests.writeMode() && !digest.equals(golden.get(key))) {
        mismatches.add(key);
      }
    }
    Path contract =
        FixturePaths.fixtures().resolve("task-contract/valid/customer-a-sandbox-refund.json");
    String contractKey = "task-contract/valid/customer-a-sandbox-refund.json#contract_digest";
    TaskContract parsed =
        Contracts.parseTrusted(
            FixturePaths.read(contract), TaskContract.SCHEMA, TaskContract::fromFields);
    computed.put(contractKey, parsed.contractDigest().value());
    if (!GoldenDigests.writeMode()
        && !parsed.contractDigest().value().equals(golden.get(contractKey))) {
      mismatches.add(contractKey);
    }
    if (GoldenDigests.writeMode()) {
      Map<String, String> merged = new TreeMap<>(golden);
      merged.putAll(computed);
      GoldenDigests.write(merged);
    }
    assertThat(mismatches)
        .as("golden digests changed; regenerate only deliberately (dev.py export-contracts)")
        .isEmpty();
  }

  static Stream<Arguments> invalidFixtures() {
    Path manifest = ROOT.resolve("invalid/cases.json");
    String text = new String(FixturePaths.read(manifest), java.nio.charset.StandardCharsets.UTF_8);
    // cases.json is a JSON array; wrap it so the strict parser (object roots only) can read it.
    JsonObject wrapped =
        StrictJsonParser.parseObject(
            ("{\"cases\":" + text + "}").getBytes(java.nio.charset.StandardCharsets.UTF_8),
            new ParseLimits(1_000_000, 4, 4_096, 1_000));
    List<Arguments> cases = new ArrayList<>();
    for (var item :
        ((dev.fuzegate.contracts.json.JsonArray) wrapped.get("cases").orElseThrow()).items()) {
      JsonObject c = (JsonObject) item;
      cases.add(
          Arguments.of(
              ((JsonString) c.get("file").orElseThrow()).value(),
              ViolationCode.valueOf(((JsonString) c.get("expected_code").orElseThrow()).value())));
    }
    return cases.stream();
  }

  @ParameterizedTest
  @MethodSource("invalidFixtures")
  void invalidProposalsFailWithTheirStableCode(String file, ViolationCode expected) {
    byte[] bytes = FixturePaths.read(ROOT.resolve("invalid").resolve(file));
    try {
      ActionProposal.parse(bytes);
      fail("accepted invalid fixture " + file);
    } catch (ContractViolation v) {
      assertThat(v.code()).as(file + ": " + v.getMessage()).isEqualTo(expected);
    }
  }

  static Stream<Arguments> equivalentFixtures() throws IOException {
    List<Arguments> cases = new ArrayList<>();
    try (Stream<Path> groups = Files.list(ROOT.resolve("equivalent"))) {
      for (Path group : groups.sorted().toList()) {
        Path base = ROOT.resolve("valid").resolve(group.getFileName() + ".json");
        try (Stream<Path> variants = Files.list(group)) {
          variants.sorted().forEach(v -> cases.add(Arguments.of(base, v)));
        }
      }
    }
    return cases.stream();
  }

  @ParameterizedTest
  @MethodSource("equivalentFixtures")
  void equivalentInputsShareTheRequestDigest(Path base, Path variant) {
    assertThat(ActionProposal.parse(FixturePaths.read(variant)).requestDigest())
        .isEqualTo(ActionProposal.parse(FixturePaths.read(base)).requestDigest());
  }

  @Test
  void customerBRefundIsAMateriallyDifferentRequest() {
    ActionProposal a =
        ActionProposal.parse(
            FixturePaths.read(ROOT.resolve("valid/refund-create-customer-a.json")));
    ActionProposal b =
        ActionProposal.parse(
            FixturePaths.read(ROOT.resolve("valid/refund-create-customer-b.json")));
    assertThat(a.requestDigest()).isNotEqualTo(b.requestDigest());
  }

  @Test
  void taskRefIsParsedOnlyAsAHint() {
    ActionProposal withRef =
        ActionProposal.parse(
            FixturePaths.read(ROOT.resolve("valid/refund-create-customer-a.json")));
    ActionProposal withoutRef =
        ActionProposal.parse(
            FixturePaths.read(ROOT.resolve("valid/refund-create-without-task-ref.json")));
    assertThat(withRef.taskRef()).isPresent();
    assertThat(withoutRef.taskRef()).isEmpty();
    // A different hint is a different request (idempotency), but it confers no authority itself.
    assertThat(withRef.requestDigest()).isNotEqualTo(withoutRef.requestDigest());
  }
}
