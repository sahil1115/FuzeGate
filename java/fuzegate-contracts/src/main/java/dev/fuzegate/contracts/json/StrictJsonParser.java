package dev.fuzegate.contracts.json;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.exc.StreamConstraintsException;
import tools.jackson.core.json.JsonFactory;

/**
 * Strict JSON reader for security-relevant input. It runs before any schema binding and rejects:
 * non-UTF-8 bytes and BOMs; duplicate member names (compared after escape decoding); non-standard
 * tokens including NaN/Infinity; fractional/exponent numbers; integers outside the I-JSON safe
 * range; unpaired surrogates and noncharacters; excessive bytes, depth, string length or collection
 * size; non-object roots and trailing content.
 *
 * <p>Tokenization uses the vetted Jackson 3 streaming parser. Jackson's own duplicate detection is
 * deliberately not used: FuzeGate checks duplicates itself so the rejection is typed and tested.
 */
public final class StrictJsonParser {

  /**
   * Tokenizer safety net only. FuzeGate's own (tighter) checks fire first for depth, strings and
   * integer range; this bounds pathological digit strings before any conversion.
   */
  private static final int MAX_NUMBER_CHARS = 1_000;

  private StrictJsonParser() {}

  /** Parses a complete JSON document whose root must be an object. */
  public static JsonObject parseObject(byte[] document, ParseLimits limits) {
    if (document.length > limits.maxBytes()) {
      throw violation(ViolationCode.DOCUMENT_TOO_LARGE, "", "document exceeds byte limit");
    }
    requireStrictUtf8(document);
    JsonFactory factory =
        JsonFactory.builder()
            .streamReadConstraints(
                StreamReadConstraints.builder()
                    .maxDocumentLength(limits.maxBytes())
                    .maxNestingDepth(limits.maxDepth() + 1)
                    .maxStringLength(limits.maxStringCodePoints() * 2 + 2)
                    .maxNameLength(limits.maxStringCodePoints() * 2 + 2)
                    .maxNumberLength(MAX_NUMBER_CHARS)
                    .build())
            .build();
    try (JsonParser parser = factory.createParser(ObjectReadContext.empty(), document)) {
      JsonToken first = parser.nextToken();
      if (first != JsonToken.START_OBJECT) {
        throw violation(ViolationCode.ROOT_NOT_OBJECT, "", "document root must be a JSON object");
      }
      JsonObject root = readObject(parser, limits, "", 1);
      if (parser.nextToken() != null) {
        throw violation(ViolationCode.TRAILING_CONTENT, "", "content after the root object");
      }
      return root;
    } catch (StreamConstraintsException e) {
      // Only reachable for pathological numbers: FuzeGate's own limits fire first otherwise.
      throw violation(ViolationCode.NUMBER_OUT_OF_RANGE, "", "tokenizer number limit exceeded");
    } catch (JacksonException e) {
      throw violation(ViolationCode.MALFORMED_JSON, "", "not valid JSON");
    }
  }

  private static JsonObject readObject(
      JsonParser parser, ParseLimits limits, String path, int depth) {
    if (depth > limits.maxDepth()) {
      throw violation(ViolationCode.NESTING_TOO_DEEP, path, "nesting depth exceeded");
    }
    Map<String, JsonValue> members = new LinkedHashMap<>();
    Set<String> seen = new HashSet<>();
    JsonToken token;
    while ((token = parser.nextToken()) != JsonToken.END_OBJECT) {
      if (token != JsonToken.PROPERTY_NAME) {
        throw violation(ViolationCode.MALFORMED_JSON, path, "expected member name");
      }
      String name = parser.currentName();
      String memberPath = path + "/" + escapePointer(name);
      checkString(name, limits, memberPath);
      if (!seen.add(name)) {
        throw violation(ViolationCode.DUPLICATE_KEY, memberPath, "duplicate member name");
      }
      if (members.size() >= limits.maxCollectionSize()) {
        throw violation(ViolationCode.COLLECTION_TOO_LARGE, path, "too many members");
      }
      members.put(name, readValue(parser, parser.nextToken(), limits, memberPath, depth));
    }
    return new JsonObject(members);
  }

  private static JsonArray readArray(
      JsonParser parser, ParseLimits limits, String path, int depth) {
    if (depth > limits.maxDepth()) {
      throw violation(ViolationCode.NESTING_TOO_DEEP, path, "nesting depth exceeded");
    }
    List<JsonValue> items = new ArrayList<>();
    JsonToken token;
    while ((token = parser.nextToken()) != JsonToken.END_ARRAY) {
      if (items.size() >= limits.maxCollectionSize()) {
        throw violation(ViolationCode.COLLECTION_TOO_LARGE, path, "too many items");
      }
      items.add(readValue(parser, token, limits, path + "/" + items.size(), depth));
    }
    return new JsonArray(items);
  }

  private static JsonValue readValue(
      JsonParser parser, JsonToken token, ParseLimits limits, String path, int depth) {
    if (token == null) {
      throw violation(ViolationCode.MALFORMED_JSON, path, "unexpected end of input");
    }
    return switch (token) {
      case START_OBJECT -> readObject(parser, limits, path, depth + 1);
      case START_ARRAY -> readArray(parser, limits, path, depth + 1);
      case VALUE_STRING -> {
        String value = parser.getString();
        checkString(value, limits, path);
        yield new JsonString(value);
      }
      case VALUE_NUMBER_INT -> readInteger(parser, path);
      case VALUE_NUMBER_FLOAT ->
          throw violation(ViolationCode.NON_INTEGER_NUMBER, path, "only integers are allowed");
      case VALUE_TRUE -> JsonBoolean.TRUE;
      case VALUE_FALSE -> JsonBoolean.FALSE;
      case VALUE_NULL -> JsonNull.INSTANCE;
      default -> throw violation(ViolationCode.MALFORMED_JSON, path, "unexpected token");
    };
  }

  private static JsonInteger readInteger(JsonParser parser, String path) {
    JsonParser.NumberType type = parser.getNumberType();
    if (type != JsonParser.NumberType.INT && type != JsonParser.NumberType.LONG) {
      throw violation(ViolationCode.NUMBER_OUT_OF_RANGE, path, "integer too large");
    }
    long value = parser.getLongValue();
    if (value > JsonInteger.MAX_SAFE || value < -JsonInteger.MAX_SAFE) {
      throw violation(ViolationCode.NUMBER_OUT_OF_RANGE, path, "integer outside I-JSON range");
    }
    return new JsonInteger(value);
  }

  private static void checkString(String value, ParseLimits limits, String path) {
    int codePoints = 0;
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (Character.isHighSurrogate(c)) {
        if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
          throw violation(ViolationCode.INVALID_UNICODE, path, "unpaired surrogate");
        }
        int cp = Character.toCodePoint(c, value.charAt(i + 1));
        if ((cp & 0xFFFE) == 0xFFFE) {
          throw violation(ViolationCode.INVALID_UNICODE, path, "Unicode noncharacter");
        }
        i++;
      } else if (Character.isLowSurrogate(c)) {
        throw violation(ViolationCode.INVALID_UNICODE, path, "unpaired surrogate");
      } else if (c == 0xFFFE || c == 0xFFFF || (c >= 0xFDD0 && c <= 0xFDEF)) {
        throw violation(ViolationCode.INVALID_UNICODE, path, "Unicode noncharacter");
      }
      codePoints++;
      if (codePoints > limits.maxStringCodePoints()) {
        throw violation(ViolationCode.STRING_TOO_LONG, path, "string exceeds length limit");
      }
    }
  }

  private static void requireStrictUtf8(byte[] document) {
    if (document.length >= 3
        && (document[0] & 0xFF) == 0xEF
        && (document[1] & 0xFF) == 0xBB
        && (document[2] & 0xFF) == 0xBF) {
      throw violation(ViolationCode.INVALID_ENCODING, "", "byte order mark is not allowed");
    }
    try {
      StandardCharsets.UTF_8
          .newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
          .decode(ByteBuffer.wrap(document));
    } catch (CharacterCodingException e) {
      throw violation(ViolationCode.INVALID_ENCODING, "", "input is not strict UTF-8");
    }
  }

  /** Escapes a member name for use as a JSON Pointer token (RFC 6901). */
  public static String escapePointer(String token) {
    return token.replace("~", "~0").replace("/", "~1");
  }

  private static ContractViolation violation(ViolationCode code, String path, String detail) {
    return new ContractViolation(code, path, detail);
  }
}
