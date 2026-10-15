package dev.fuzegate.testing;

import static dev.fuzegate.testing.RefundFixtures.count;
import static dev.fuzegate.testing.RefundFixtures.shape;
import static dev.fuzegate.testing.RefundFixtures.text;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.testing.RefundFixtures.Shape;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * LUW-P2 R2: the REAL upgrade of a real PostgreSQL database that stops at V25 to the actual V26,
 * through the same migration runner the migration job uses (design §23). V26 refuses to apply while
 * a refund reservation is HELD or HELD_UNKNOWN, changes nothing when it refuses (transactional),
 * never clears UNKNOWN, releases a hold or deletes evidence, and applies once nothing is
 * unresolved. The local upgrade precondition is that the old writers are stopped; a rolling upgrade
 * is not claimed.
 */
@Tag("LUW-P2")
class RefundClaimsMigrationIT {

  private static final String ACME = "tenant-acme";
  private static final String DESTINATION = "dest-synthetic-payments";

  private final PostgresFixture db = PostgresFixture.shared();

  private static String name(String stem) {
    return "fuzegate_p2mig_" + stem + "_" + UUID.randomUUID().toString().substring(0, 6);
  }

  private static String schemaVersion(Connection c) throws SQLException {
    return text(
        c, "select max(version::int)::text from fuzegate.flyway_schema_history where success");
  }

  /** Everything V26 must leave exactly as it was when it refuses. */
  private record Snapshot(
      String version,
      long evidence,
      String reservation,
      String ledger,
      boolean table,
      boolean guard) {}

  private static Snapshot snapshot(Connection c, Shape s) throws SQLException {
    return new Snapshot(
        schemaVersion(c),
        count(c, "select count(*) from fuzegate.evidence_records"),
        text(
            c, "select state from fuzegate.reservations where reservation_id = ?", s.reservation()),
        text(
            c,
            "select status from fuzegate.side_effect_ledger where reservation_id = ?",
            s.reservation()),
        "t".equals(text(c, "select to_regclass('fuzegate.refund_target_claims') is not null")),
        "t"
            .equals(
                text(
                    c,
                    "select to_regprocedure('fuzegate.assert_no_unresolved_refund_reservations()')"
                        + " is not null")));
  }

  private void refuses(String database, Shape s, String heldCount, String unknownCount)
      throws Exception {
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      Snapshot before = snapshot(owner, s);
      assertThat(before.version()).isEqualTo("25");
      assertThat(before.table()).isFalse();
      assertThatThrownBy(() -> db.upgrade(database))
          .hasMessageContaining("V26")
          .hasMessageContaining(heldCount + " refund reservation(s) are HELD")
          .hasMessageContaining(unknownCount + " are HELD_UNKNOWN")
          .hasMessageContaining("nothing was changed");
      assertThat(snapshot(owner, s))
          .as("the refusal rolled back completely: no table, no function, same state and evidence")
          .isEqualTo(before);
    }
  }

  /** AT-P2-13a: a HELD refund reservation blocks the upgrade, which then changes nothing. */
  @Test
  @Tag("AT-P2-13a")
  void v26RefusesWhileARefundReservationIsHeldAndChangesNothing() throws Exception {
    String database = db.databaseAtVersion(name("held"), "25");
    Shape s;
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      owner.setAutoCommit(false);
      s = shape(owner, ACME, DESTINATION, "order-mig-1", "pay-mig-1", true, false);
      owner.commit();
    }
    refuses(database, s, "1", "0");
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      assertThat(snapshot(owner, s).reservation()).isEqualTo("HELD");
      assertThat(snapshot(owner, s).ledger()).isEqualTo("RESERVED");
    }
  }

  /**
   * AT-P2-13b: a HELD_UNKNOWN refund reservation (an uncertain, post-intent effect) blocks the
   * upgrade; the migration never clears the UNKNOWN to make itself pass.
   */
  @Test
  @Tag("AT-P2-13b")
  void v26RefusesWhileARefundReservationIsHeldUnknownAndNeverClearsIt() throws Exception {
    String database = db.databaseAtVersion(name("unknown"), "25");
    Shape s;
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      owner.setAutoCommit(false);
      s = shape(owner, ACME, DESTINATION, "order-mig-2", "pay-mig-2", true, false);
      owner.commit();
      owner.setAutoCommit(true);
      RefundFixtures.makeUnknown(owner, s);
    }
    refuses(database, s, "0", "1");
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      assertThat(snapshot(owner, s).reservation()).isEqualTo("HELD_UNKNOWN");
      assertThat(snapshot(owner, s).ledger()).isEqualTo("UNKNOWN");
      assertThat(text(owner, "select state from fuzegate.actions where action_id = ?", s.action()))
          .isEqualTo("UNKNOWN");
    }
  }

  /**
   * AT-P2-13c: once nothing is unresolved the real upgrade succeeds: exactly V26 runs, V1-V25 keep
   * their recorded checksums, resolved state is untouched, nothing is back-filled, and the upgraded
   * database enforces the claims for a new refund reservation.
   */
  @Test
  @Tag("AT-P2-13c")
  void v26AppliesOnceNothingIsUnresolvedAndKeepsEarlierMigrationsIntact() throws Exception {
    String database = db.databaseAtVersion(name("ok"), "25");
    Shape resolved;
    String historyBefore;
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      owner.setAutoCommit(false);
      resolved = shape(owner, ACME, DESTINATION, "order-mig-3", "pay-mig-3", true, false);
      owner.commit();
      owner.setAutoCommit(true);
      RefundFixtures.release(owner, resolved);
      historyBefore =
          text(
              owner,
              "select string_agg(version || ':' || checksum, ',' order by installed_rank) from"
                  + " fuzegate.flyway_schema_history where success");
    }
    MigrateResult result = db.upgrade(database);
    assertThat(result.success).isTrue();
    assertThat(result.migrationsExecuted).as("exactly V26").isEqualTo(1);
    assertThat(result.targetSchemaVersion).isEqualTo("26");
    try (Connection owner = db.connect(DbRole.MIGRATOR, database)) {
      assertThat(schemaVersion(owner)).isEqualTo("26");
      String historyAfter =
          text(
              owner,
              "select string_agg(version || ':' || checksum, ',' order by installed_rank) from"
                  + " fuzegate.flyway_schema_history where success and version::int <= 25");
      assertThat(historyAfter).as("V1-V25 unchanged").isEqualTo(historyBefore);
      assertThat(
              text(
                  owner,
                  "select state from fuzegate.reservations where reservation_id = ?",
                  resolved.reservation()))
          .isEqualTo("RELEASED");
      assertThat(count(owner, "select count(*) from fuzegate.refund_target_claims"))
          .as("no back-fill")
          .isZero();
      // The upgraded database enforces the claims: a complete refund reservation commits only
      // with them.
      owner.setAutoCommit(false);
      Shape fresh = shape(owner, ACME, DESTINATION, "order-mig-4", "pay-mig-4", true, true);
      assertThat(fresh.claim()).isEqualTo("CLAIMED");
      owner.commit();
      owner.setAutoCommit(false);
      shape(owner, ACME, DESTINATION, "order-mig-5", "pay-mig-5", true, false);
      assertThatThrownBy(owner::commit)
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("23514"));
      owner.rollback();
    }
  }
}
