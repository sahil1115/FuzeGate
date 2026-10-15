package dev.fuzegate.supervisor.recovery;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.verifier.EvidenceVerifier;
import dev.fuzegate.verifier.Formats;
import dev.fuzegate.verifier.TrustRoot;
import dev.fuzegate.verifier.WitnessState;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import javax.sql.DataSource;

/**
 * Restore fencing on the supervisor's own identity and connections (Phase 17, ADR-0023).
 *
 * <p>The external high-water mark is the independent witness's signed state: the last cosigned head
 * of every evidence stream. A database whose journal ends before a witnessed head (or holds another
 * record there) has been restored or forked, and the fence goes up: the database itself then
 * refuses every new intent, grant claim, reservation, grant, dispatch and task activation, and
 * every journal append. Recovery, all fail closed:
 *
 * <ol>
 *   <li>{@link #continueJournal}: the customer's export, verified exactly as a customer would
 *       (VERIFIED_TO_WITNESSED_HEAD, nothing less), is imported record by record and checkpoint by
 *       checkpoint, byte for byte; any conflict aborts the import;
 *   <li>{@link #resetAuthority}: exported terminal states and revocations are re-applied, every
 *       remaining ACTIVE task pauses at a new generation, open approvals and unconsumed grants die,
 *       exported intents the restore lost are held;
 *   <li>the broker's recovery-hold reconciler resolves holds from the provider's records;
 *   <li>{@link #lift}: refused while any hold is open, any provider effect is unexplained, or the
 *       journal does not hold the witnessed heads.
 * </ol>
 *
 * V18 retains the fence even after reconciliation: the exported journal and restored activation
 * ledger cannot establish fresh kill/run/policy authority. Legitimate reopening is blocked pending
 * an independently verified recovery protocol (G18-02/G18-05b); ordinary task review cannot lift
 * it.
 */
public final class RestoreFence {

  /** Where the journal stands against the witnessed heads. */
  public enum Position {
    CURRENT,
    BEHIND,
    FORKED
  }

  /**
   * What the database reports (no heads, nonce or detail).
   *
   * @param epoch recovery epoch
   * @param state OPEN or FENCED
   * @param journalState CURRENT, BEHIND, FORKED or CONTINUED
   * @param authorityReset whether authority has been reset in this epoch
   * @param openHolds unresolved recovery holds
   * @param confirmedEffects provider effects recorded for held actions
   * @param unexplainedEffects provider effects nothing accounts for
   */
  public record Status(
      long epoch,
      String state,
      String journalState,
      boolean authorityReset,
      long openHolds,
      long confirmedEffects,
      long unexplainedEffects) {}

  private static final ParseLimits SEGMENT_LIMITS = new ParseLimits(8_388_608, 5, 262_144, 20_000);

  private final DataSource dataSource;
  private final Clock clock;

  public RestoreFence(DataSource supervisorData, Clock clock) {
    this.dataSource = supervisorData;
    this.clock = clock;
  }

  /** The witness's signed heads, verified against the pinned trust root (throws if not). */
  public static List<WitnessState.Head> witnessedHeads(byte[] witnessState, TrustRoot trust) {
    return WitnessState.verifiedHeads(witnessState, trust);
  }

  private static String headsJson(List<WitnessState.Head> heads) {
    List<JsonValue> items = new ArrayList<>();
    for (WitnessState.Head h : heads) {
      items.add(
          JsonObject.builder()
              .put("tenant_id", h.tenant())
              .put("stream_kind", h.streamKind())
              .put("stream_id", h.streamId())
              .put("seq_to", h.seqTo())
              .put("head_hash", h.headHash())
              .build());
    }
    return CanonicalJson.string(new JsonArray(items));
  }

  /** Where the journal stands against the witnessed heads. */
  public Position position(List<WitnessState.Head> heads) throws SQLException {
    return Position.valueOf(
        text("select fuzegate.recovery_journal_position(?::jsonb)", headsJson(heads)));
  }

  /**
   * Declares the fence when the journal is behind or forked; returns the epoch it declared, or
   * empty when the journal holds every witnessed head.
   */
  public Optional<Long> checkAndDeclare(
      List<WitnessState.Head> heads, String actor, Duration absenceWindow) throws SQLException {
    Position position = position(heads);
    if (position == Position.CURRENT) {
      return Optional.empty();
    }
    return Optional.of(declare(actor, "RESTORE_DETECTED_" + position.name(), heads, absenceWindow));
  }

  /** Declares the fence (idempotent while it is up). */
  public long declare(
      String actor, String reason, List<WitnessState.Head> heads, Duration absenceWindow)
      throws SQLException {
    return Long.parseLong(
        text(
            "select fuzegate.declare_recovery_fence(?, ?, ?::jsonb, ?)",
            actor,
            reason,
            headsJson(heads),
            (int) absenceWindow.toSeconds()));
  }

  /**
   * Continues the journal from the customer's export. The export must verify to the witnessed head
   * under the pinned trust root and the witness state; every record and checkpoint is then imported
   * in one transaction, and any conflict rolls all of it back. Returns CONTINUED or a refusal code.
   */
  public String continueJournal(
      long epoch, Path export, TrustRoot trust, byte[] witnessState, String actor)
      throws SQLException {
    EvidenceVerifier.Result verified =
        EvidenceVerifier.verify(
            new EvidenceVerifier.Inputs(
                export,
                trust,
                Optional.of(witnessState),
                Optional.empty(),
                Optional.empty(),
                clock.instant()));
    if (verified.verdict() != EvidenceVerifier.Verdict.VERIFIED_TO_WITNESSED_HEAD) {
      return "EXPORT_NOT_VERIFIED_" + verified.verdict().name();
    }
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try {
        String begun = text(c, "select fuzegate.recovery_begin_import(?)", epoch);
        if (!"IMPORTING".equals(begun)) {
          c.rollback();
          return begun;
        }
        for (Path stream : streams(export)) {
          String refused = importStream(c, epoch, stream);
          if (refused != null) {
            c.rollback();
            return refused;
          }
        }
        c.commit();
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
    return text("select fuzegate.recovery_finish_import(?, ?)", epoch, actor);
  }

  private static List<Path> streams(Path export) {
    List<Path> out = new ArrayList<>();
    for (String kind : List.of("TASK", "TENANT")) {
      Path dir = export.resolve(Formats.STREAMS).resolve(kind);
      if (!Files.isDirectory(dir)) {
        continue;
      }
      try (Stream<Path> s = Files.list(dir)) {
        s.filter(Files::isDirectory).sorted().forEach(out::add);
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
    }
    return out;
  }

  /** Imports one stream's segments in order; returns null, or the refusal code. */
  private static String importStream(Connection c, long epoch, Path stream) throws SQLException {
    List<Path> segments;
    try (Stream<Path> s = Files.list(stream)) {
      segments =
          s.filter(p -> Formats.SEGMENT_FILE.matcher(p.getFileName().toString()).matches())
              .sorted()
              .toList();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    for (Path file : segments) {
      JsonObject segment;
      try {
        segment = StrictJsonParser.parseObject(Files.readAllBytes(file), SEGMENT_LIMITS);
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
      JsonObject checkpoint = (JsonObject) segment.get("checkpoint").orElseThrow();
      String tenant = string(checkpoint, "tenant_id");
      String kind = string(checkpoint, "stream_kind");
      String streamId = string(checkpoint, "stream_id");
      for (JsonValue item : ((JsonArray) segment.get("records").orElseThrow()).items()) {
        JsonObject r = (JsonObject) item;
        String answer =
            text(
                c,
                "select fuzegate.recovery_import_record(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                epoch,
                tenant,
                kind,
                streamId,
                ((JsonInteger) r.get("seq").orElseThrow()).value(),
                string(r, "prev_hash"),
                string(r, "record_hash"),
                string(r, "record_type"),
                string(r, "body").getBytes(StandardCharsets.UTF_8));
        if (!"IMPORTED".equals(answer) && !"ALREADY_PRESENT".equals(answer)) {
          return "EXPORT_RECORD_" + answer;
        }
      }
      JsonObject signature = (JsonObject) segment.get("signature").orElseThrow();
      String recorded =
          text(
              c,
              "select fuzegate.recovery_import_checkpoint(?, ?, ?)",
              epoch,
              CanonicalJson.bytes(checkpoint),
              string(signature, "value"));
      if (!"RECORDED".equals(recorded) && !"ALREADY_RECORDED".equals(recorded)) {
        return "EXPORT_CHECKPOINT_" + recorded;
      }
    }
    return null;
  }

  /** Resets authority from the continued journal; returns the database's JSON summary. */
  public String resetAuthority(long epoch, String actor) throws SQLException {
    return text("select fuzegate.recovery_reset_authority(?, ?)::text", epoch, actor);
  }

  /** Records a provider effect nothing accounts for (from the provider's audit listing). */
  public String reportUnexplained(
      String tenant, String downstreamKey, String providerReference, long amount, String currency)
      throws SQLException {
    return text(
        "select fuzegate.recovery_report_unexplained(?, ?, ?, ?, ?)",
        tenant,
        downstreamKey,
        providerReference,
        amount,
        currency);
  }

  /**
   * Evaluates recovery prerequisites. V18 returns AUTHORITY_FRESHNESS_UNPROVEN once the older
   * prerequisites pass, retaining the fence; no supported local override exists.
   */
  public String lift(long epoch, String actor) throws SQLException {
    return text("select fuzegate.lift_recovery_fence(?, ?)", epoch, actor);
  }

  public Status status() throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s = c.prepareStatement("select * from fuzegate.recovery_status()");
        ResultSet r = s.executeQuery()) {
      if (!r.next()) {
        throw new SQLException("no recovery status");
      }
      return new Status(
          r.getLong("epoch"),
          r.getString("state"),
          r.getString("journal_state"),
          r.getBoolean("authority_reset"),
          r.getLong("open_holds"),
          r.getLong("confirmed_effects"),
          r.getLong("unexplained_effects"));
    }
  }

  private static String string(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private String text(String sql, Object... args) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      return text(c, sql, args);
    }
  }

  private static String text(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (ResultSet r = s.executeQuery()) {
        return r.next() ? r.getString(1) : null;
      }
    }
  }
}
