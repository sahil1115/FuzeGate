package dev.fuzegate.testing.evidence;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.PrettyJson;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * TEST-ONLY evidence destination for one test case attempt: {@code
 * <root>/<campaign>/<invocation>/<case>/attempt-<n>/}. Every attempt gets a fresh directory and
 * every file is created new, so earlier evidence is never replaced; a collision fails instead. On
 * {@link #complete()} (or {@link #partial(String)}) a manifest records each file's relative path,
 * byte length and SHA-256. An attempt directory without a manifest is incomplete. Hashes show byte
 * consistency of the retained files; they prove nothing about external custody.
 */
public final class EvidenceArchive {
  /** System property naming the campaign (for example the report directory). */
  public static final String CAMPAIGN_PROPERTY = "fuzegate.evidence.campaign";

  /** System property naming this invocation; unique per run of the test JVM. */
  public static final String INVOCATION_PROPERTY = "fuzegate.evidence.invocation";

  public static final String MANIFEST = "manifest.json";

  private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,119}");
  private static final ParseLimits MANIFEST_LIMITS =
      new ParseLimits(16 * 1024 * 1024, 6, 4_096, 100_000);
  private static final String DEFAULT_INVOCATION =
      "jvm-" + ProcessHandle.current().pid() + "-" + UUID.randomUUID();

  private final Path directory;
  private final String campaign;
  private final String invocation;
  private final String caseId;
  private final int attempt;
  private final Map<String, Entry> entries = new TreeMap<>();
  private boolean closed;

  /** One retained file. */
  public record Entry(String path, long bytes, String sha256) {}

  private EvidenceArchive(
      Path directory, String campaign, String invocation, String caseId, int attempt) {
    this.directory = directory;
    this.campaign = campaign;
    this.invocation = invocation;
    this.caseId = caseId;
    this.attempt = attempt;
  }

  /**
   * Opens a fresh attempt, taking campaign and invocation from system properties. If a test scope
   * is active ({@link EvidenceScopeExtension}), the attempt is sealed when that scope ends, with
   * that scope's actual outcome, unless its owner sealed it first.
   */
  public static EvidenceArchive openFromSystemProperties(Path root, String caseId)
      throws IOException {
    EvidenceArchive archive =
        open(
            root,
            System.getProperty(CAMPAIGN_PROPERTY, "unlabelled"),
            System.getProperty(INVOCATION_PROPERTY, DEFAULT_INVOCATION),
            caseId);
    synchronized (SCOPES) {
      Scope current = SCOPES.peek();
      if (current != null) {
        current.archives().add(archive);
      }
    }
    return archive;
  }

  private record Scope(String id, List<EvidenceArchive> archives) {}

  private static final java.util.Deque<Scope> SCOPES = new java.util.ArrayDeque<>();

  /** Starts a test (or test-class) scope; archives opened inside it are sealed when it ends. */
  public static void enterScope(String id) {
    Objects.requireNonNull(id, "id");
    synchronized (SCOPES) {
      SCOPES.push(new Scope(id, new ArrayList<>()));
    }
  }

  /**
   * Ends a scope and seals every archive opened in it that is still open: COMPLETE when the scope
   * succeeded, otherwise PARTIAL with the failure. Archives already sealed by their owner are left
   * alone. Returns the attempt directories this call sealed.
   */
  public static List<Path> exitScope(String id, Throwable failure) throws IOException {
    List<EvidenceArchive> toSeal = new ArrayList<>();
    synchronized (SCOPES) {
      while (!SCOPES.isEmpty()) {
        Scope s = SCOPES.pop();
        toSeal.addAll(s.archives());
        if (s.id().equals(id)) {
          break;
        }
      }
    }
    List<Path> sealed = new ArrayList<>();
    for (EvidenceArchive a : toSeal) {
      if (a.sealIfOpen(failure)) {
        sealed.add(a.directory());
      }
    }
    return sealed;
  }

  private synchronized boolean sealIfOpen(Throwable failure) throws IOException {
    if (closed) {
      return false;
    }
    if (failure == null) {
      seal("COMPLETE", null);
    } else {
      String text = failure.toString();
      seal("PARTIAL", "test failed: " + text.substring(0, Math.min(text.length(), 500)));
    }
    return true;
  }

  public synchronized boolean sealed() {
    return closed;
  }

  /** Opens the next unused {@code attempt-<n>} directory; an existing one is never reused. */
  public static EvidenceArchive open(Path root, String campaign, String invocation, String caseId)
      throws IOException {
    Objects.requireNonNull(root, "root");
    id(campaign, "campaign");
    id(invocation, "invocation");
    id(caseId, "case");
    Path caseDirectory = root.resolve(campaign).resolve(invocation).resolve(caseId);
    Files.createDirectories(caseDirectory);
    for (int n = 1; n <= 1_000; n++) {
      Path candidate = caseDirectory.resolve("attempt-" + n);
      try {
        Files.createDirectory(candidate);
        return new EvidenceArchive(candidate, campaign, invocation, caseId, n);
      } catch (FileAlreadyExistsException taken) {
        // Try the next attempt number; never write into an existing attempt.
      }
    }
    throw new IOException("too many attempts for " + caseDirectory);
  }

  public Path directory() {
    return directory;
  }

  /** Writes a new file; fails with {@link FileAlreadyExistsException} if the path is taken. */
  public synchronized Path write(String relative, byte[] content) throws IOException {
    if (closed) {
      throw new IllegalStateException("archive attempt already closed");
    }
    Path target = resolve(relative);
    Files.createDirectories(target.getParent());
    Files.write(target, content, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    String key = directory.relativize(target).toString().replace('\\', '/');
    entries.put(key, new Entry(key, content.length, sha256(content)));
    return target;
  }

  public Path copyFile(String relative, Path source) throws IOException {
    return write(relative, Files.readAllBytes(source));
  }

  /** Copies every regular file under {@code source} to {@code relativeDirectory}. */
  public void copyTree(String relativeDirectory, Path source) throws IOException {
    List<Path> files;
    try (var walk = Files.walk(source)) {
      files = walk.filter(Files::isRegularFile).sorted().toList();
    }
    for (Path file : files) {
      String inner = source.relativize(file).toString().replace('\\', '/');
      copyFile(relativeDirectory + "/" + inner, file);
    }
  }

  /** Seals the attempt as complete with its manifest. */
  public synchronized Path complete() throws IOException {
    return seal("COMPLETE", null);
  }

  /** Seals the attempt as partial, recording why. */
  public synchronized Path partial(String reason) throws IOException {
    return seal("PARTIAL", Objects.requireNonNull(reason, "reason"));
  }

  private Path seal(String status, String reason) throws IOException {
    if (closed) {
      throw new IllegalStateException("archive attempt already closed");
    }
    closed = true;
    Map<String, JsonValue> m = new LinkedHashMap<>();
    m.put("status", new JsonString(status));
    if (reason != null) {
      m.put("reason", new JsonString(reason));
    }
    m.put("campaign", new JsonString(campaign));
    m.put("invocation", new JsonString(invocation));
    m.put("case", new JsonString(caseId));
    m.put("attempt", new JsonInteger(attempt));
    m.put(
        "note",
        new JsonString("SHA-256 shows byte consistency of retained files, not external custody"));
    List<JsonValue> files = new ArrayList<>();
    for (Entry e : entries.values()) {
      Map<String, JsonValue> f = new LinkedHashMap<>();
      f.put("path", new JsonString(e.path()));
      f.put("bytes", new JsonInteger(e.bytes()));
      f.put("sha256", new JsonString(e.sha256()));
      files.add(new JsonObject(f));
    }
    m.put("files", new JsonArray(files));
    Path manifest = directory.resolve(MANIFEST);
    Files.writeString(
        manifest,
        PrettyJson.string(new JsonObject(m)),
        StandardCharsets.UTF_8,
        StandardOpenOption.CREATE_NEW,
        StandardOpenOption.WRITE);
    return manifest;
  }

  /** Result of re-checking an attempt directory against its manifest. */
  public record Verification(
      String status, List<String> missing, List<String> changed, List<String> unlisted) {
    public boolean intact() {
      return missing.isEmpty() && changed.isEmpty() && unlisted.isEmpty();
    }
  }

  /**
   * Re-reads the manifest and every listed file. {@code status} is the sealed status, or {@code
   * NO_MANIFEST} for an incomplete attempt (every file is then reported unlisted).
   */
  public static Verification verify(Path attemptDirectory) throws IOException {
    Path manifest = attemptDirectory.resolve(MANIFEST);
    List<String> present = new ArrayList<>();
    try (var walk = Files.walk(attemptDirectory)) {
      for (Path p : walk.filter(Files::isRegularFile).sorted().toList()) {
        if (!p.equals(manifest)) {
          present.add(attemptDirectory.relativize(p).toString().replace('\\', '/'));
        }
      }
    }
    if (!Files.exists(manifest)) {
      return new Verification("NO_MANIFEST", List.of(), List.of(), present);
    }
    JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(manifest), MANIFEST_LIMITS);
    String status = ((JsonString) root.get("status").orElseThrow()).value();
    List<String> missing = new ArrayList<>();
    List<String> changed = new ArrayList<>();
    List<String> listed = new ArrayList<>();
    for (JsonValue item : ((JsonArray) root.get("files").orElseThrow()).items()) {
      JsonObject f = (JsonObject) item;
      String path = ((JsonString) f.get("path").orElseThrow()).value();
      long bytes = ((JsonInteger) f.get("bytes").orElseThrow()).value();
      String sha = ((JsonString) f.get("sha256").orElseThrow()).value();
      listed.add(path);
      Path file = attemptDirectory.resolve(path).normalize();
      if (!file.startsWith(attemptDirectory) || !Files.isRegularFile(file)) {
        missing.add(path);
        continue;
      }
      byte[] content = Files.readAllBytes(file);
      if (content.length != bytes || !sha256(content).equals(sha)) {
        changed.add(path);
      }
    }
    List<String> unlisted = new ArrayList<>(present);
    unlisted.removeAll(listed);
    return new Verification(status, missing, changed, unlisted);
  }

  private Path resolve(String relative) {
    Objects.requireNonNull(relative, "relative");
    Path target = directory.resolve(relative).normalize();
    if (relative.isBlank()
        || Path.of(relative).isAbsolute()
        || !target.startsWith(directory)
        || target.equals(directory)
        || target.getFileName().toString().equals(MANIFEST)) {
      throw new IllegalArgumentException("evidence path must stay inside the attempt: " + relative);
    }
    return target;
  }

  private static void id(String value, String what) {
    if (value == null || !ID.matcher(value).matches()) {
      throw new IllegalArgumentException("invalid " + what + " identifier");
    }
  }

  static String sha256(byte[] content) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }
}
