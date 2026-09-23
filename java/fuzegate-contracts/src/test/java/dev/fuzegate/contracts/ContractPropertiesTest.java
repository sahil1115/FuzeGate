package dev.fuzegate.contracts;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonNull;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.PrettyJson;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TaskId;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.stream.Stream;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Assume;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.LongRange;
import org.junit.jupiter.api.Tag;

/**
 * Property tests for parsing and hashing (jqwik; seeds are printed on failure for reproduction).
 * AT-CANON-01..06, ADV-09.
 */
@Tag("AT-CANON-05")
@Tag("ADV-09")
class ContractPropertiesTest {

  private static final ParseLimits GENEROUS = new ParseLimits(1_000_000, 16, 10_000, 1_000);
  private static final String MUTATION_CHARS = "{}[]\",:\\0123456789eE.-+ tfn\0";
  private static final String ID_CHARS =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

  @Provide
  Arbitrary<ActionProposal> refunds() {
    Arbitrary<String> ids =
        Arbitraries.strings().withChars(ID_CHARS).ofMinLength(1).ofMaxLength(24);
    Arbitrary<Long> amounts = Arbitraries.longs().between(1, 9_007_199_254_740_991L);
    Arbitrary<String> currencies = Arbitraries.of("USD", "EUR", "JPY", "GBP", "CHF");
    Arbitrary<Optional<String>> rationale =
        Arbitraries.strings().withChars(ID_CHARS + " .,;:!?-").ofMaxLength(300).optional();
    Arbitrary<Optional<String>> taskRef = ids.optional();
    return Combinators.combine(
            ids,
            ids,
            taskRef,
            ids,
            amounts,
            currencies,
            Arbitraries.of(RefundReason.class),
            rationale)
        .as(
            (request, key, task, order, amount, currency, reason, why) ->
                new ActionProposal(
                    new RequestId(request),
                    new IdempotencyKey(key),
                    task.map(TaskId::new),
                    new RefundCreateArguments(
                        new ResourceId(order), new Money(amount, currency), reason),
                    why));
  }

  @Property(tries = 300)
  void proposalsRoundTripThroughCanonicalBytes(@ForAll("refunds") ActionProposal proposal) {
    byte[] canonical = CanonicalJson.bytes(proposal.toJson());
    ActionProposal parsed = ActionProposal.parse(canonical);
    assertThat(parsed).isEqualTo(proposal);
    assertThat(CanonicalJson.bytes(parsed.toJson())).isEqualTo(canonical);
    assertThat(parsed.requestDigest()).isEqualTo(proposal.requestDigest());
  }

  @Property(tries = 300)
  void memberOrderAndWhitespaceNeverChangeTheDigest(
      @ForAll("refunds") ActionProposal proposal, @ForAll Random random) {
    String scrambled = scramble(proposal.toJson(), random);
    ActionProposal parsed = ActionProposal.parse(scrambled.getBytes(StandardCharsets.UTF_8));
    assertThat(parsed.requestDigest()).isEqualTo(proposal.requestDigest());
  }

  @Property(tries = 300)
  void differentAmountsNeverShareADigest(
      @ForAll("refunds") ActionProposal proposal,
      @ForAll @LongRange(min = 1, max = 9_007_199_254_740_991L) long otherAmount) {
    RefundCreateArguments args = (RefundCreateArguments) proposal.arguments();
    Assume.that(otherAmount != args.amount().minorUnits());
    ActionProposal other =
        new ActionProposal(
            proposal.requestId(),
            proposal.idempotencyKey(),
            proposal.taskRef(),
            new RefundCreateArguments(
                args.orderId(), new Money(otherAmount, args.amount().currency()), args.reason()),
            proposal.rationale());
    assertThat(other.requestDigest()).isNotEqualTo(proposal.requestDigest());
  }

  @Provide
  Arbitrary<byte[]> fixtureBytes() throws IOException {
    Path valid = FixturePaths.fixtures().resolve("action-proposal/valid");
    List<byte[]> files = new ArrayList<>();
    try (Stream<Path> list = Files.list(valid)) {
      list.sorted().forEach(p -> files.add(FixturePaths.read(p)));
    }
    return Arbitraries.of(files);
  }

  /**
   * Bounded fuzzing: random byte-level mutations never escape as anything but a ContractViolation.
   */
  @Property(tries = 2000)
  void mutatedInputsFailClosed(@ForAll("fixtureBytes") byte[] base, @ForAll Random random) {
    byte[] mutated = mutate(base, random);
    try {
      ActionProposal.parse(mutated);
    } catch (ContractViolation expected) {
      // Rejected with a stable code: the only acceptable failure mode.
    }
  }

  @Property(tries = 300)
  void canonicalizationIsIdempotentForArbitraryTrees(@ForAll Random random) {
    JsonObject tree = (JsonObject) randomTree(random, 0, true);
    byte[] canonical = CanonicalJson.bytes(tree);
    JsonObject reparsed = StrictJsonParser.parseObject(canonical, GENEROUS);
    assertThat(CanonicalJson.bytes(reparsed)).isEqualTo(canonical);
    JsonObject fromPretty =
        StrictJsonParser.parseObject(
            PrettyJson.string(tree).getBytes(StandardCharsets.UTF_8), GENEROUS);
    assertThat(CanonicalJson.bytes(fromPretty)).isEqualTo(canonical);
  }

  private static byte[] mutate(byte[] base, Random random) {
    List<Byte> bytes = new ArrayList<>();
    for (byte b : base) {
      bytes.add(b);
    }
    int mutations = 1 + random.nextInt(3);
    for (int i = 0; i < mutations && !bytes.isEmpty(); i++) {
      int at = random.nextInt(bytes.size());
      switch (random.nextInt(4)) {
        case 0 -> bytes.set(at, (byte) random.nextInt(256));
        case 1 -> bytes.remove(at);
        case 2 ->
            bytes.add(at, (byte) MUTATION_CHARS.charAt(random.nextInt(MUTATION_CHARS.length())));
        default -> bytes.subList(at, bytes.size()).clear();
      }
    }
    byte[] out = new byte[bytes.size()];
    for (int i = 0; i < out.length; i++) {
      out[i] = bytes.get(i);
    }
    return out;
  }

  private static String scramble(JsonValue value, Random random) {
    String[] spaces = {"", " ", "\n", "\t", "  \r\n"};
    String ws = spaces[random.nextInt(spaces.length)];
    return switch (value) {
      case JsonObject object -> {
        List<Map.Entry<String, JsonValue>> entries = new ArrayList<>(object.members().entrySet());
        Collections.shuffle(entries, random);
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, JsonValue> e : entries) {
          parts.add(
              ws
                  + CanonicalJson.string(new JsonString(e.getKey()))
                  + ws
                  + ":"
                  + ws
                  + scramble(e.getValue(), random));
        }
        yield "{" + String.join("," + ws, parts) + ws + "}";
      }
      case JsonArray array -> {
        List<String> parts = new ArrayList<>();
        array.items().forEach(i -> parts.add(ws + scramble(i, random)));
        yield "[" + String.join(",", parts) + ws + "]";
      }
      default -> CanonicalJson.string(value);
    };
  }

  private static JsonValue randomTree(Random random, int depth, boolean forceObject) {
    int kind = forceObject ? 0 : random.nextInt(depth >= 4 ? 4 : 6);
    return switch (kind) {
      case 0 -> {
        Map<String, JsonValue> members = new LinkedHashMap<>();
        int n = random.nextInt(5);
        for (int i = 0; i < n; i++) {
          members.putIfAbsent(randomString(random), randomTree(random, depth + 1, false));
        }
        yield new JsonObject(members);
      }
      case 1 -> new JsonString(randomString(random));
      case 2 -> new JsonInteger(random.nextLong(-9_007_199_254_740_991L, 9_007_199_254_740_992L));
      case 3 -> random.nextBoolean() ? JsonBoolean.of(random.nextBoolean()) : JsonNull.INSTANCE;
      default -> {
        List<JsonValue> items = new ArrayList<>();
        int n = random.nextInt(4);
        for (int i = 0; i < n; i++) {
          items.add(randomTree(random, depth + 1, false));
        }
        yield new JsonArray(items);
      }
    };
  }

  /** Random Unicode scalar values (no surrogates, no noncharacters), including controls. */
  private static String randomString(Random random) {
    StringBuilder out = new StringBuilder();
    int length = random.nextInt(8);
    while (out.codePointCount(0, out.length()) < length) {
      int cp = random.nextBoolean() ? random.nextInt(0x80) : random.nextInt(0x10FFFF + 1);
      boolean surrogate = cp >= 0xD800 && cp <= 0xDFFF;
      boolean noncharacter = (cp & 0xFFFE) == 0xFFFE || (cp >= 0xFDD0 && cp <= 0xFDEF);
      if (!surrogate && !noncharacter) {
        out.appendCodePoint(cp);
      }
    }
    return out.toString();
  }
}
