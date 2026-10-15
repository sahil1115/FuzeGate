package dev.fuzegate.testing;

import static dev.fuzegate.testing.RefundFixtures.count;
import static dev.fuzegate.testing.RefundFixtures.exec;
import static dev.fuzegate.testing.RefundFixtures.shape;
import static dev.fuzegate.testing.RefundFixtures.text;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.testing.RefundFixtures.Shape;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * LUW-P2 database rules of V26, checked directly on real PostgreSQL (design {@code
 * luw-p2-refund-containment-design.md} §3, §7, §23): one active claim per tenant, destination and
 * order, and per payment; the unique index alone closes the race; a claim lock wait is bounded and
 * its transaction-local setting restored; only the broker may execute the one writer and no runtime
 * role holds a table privilege; claims are immutable but for one release; and a refund reservation
 * commits only with its two claims. Nothing here is the broker's code.
 */
@Tag("LUW-P2")
class RefundTargetClaimsIT {

  private static final String ACME = "tenant-acme";
  private static final String GLOBEX = "tenant-globex";
  private static final String D1 = "dest-synthetic-payments";
  private static final String D2 = "dest-elsewhere";
  private static final String CLAIM_FUNCTION =
      "fuzegate.claim_refund_targets(text,text,text,text,text,text)";

  private final PostgresFixture db = PostgresFixture.shared();
  private final String database = db.migratedDatabase("fuzegate_p2claims");

  private Connection owner() throws SQLException {
    return db.connect(DbRole.MIGRATOR, database);
  }

  private static String id(String prefix) {
    return prefix + "-" + java.util.UUID.randomUUID().toString().substring(0, 10);
  }

  /** A committed, complete refund reservation holding both claims. */
  private Shape committed(String tenant, String destination, String order, String payment)
      throws SQLException {
    try (Connection c = owner()) {
      c.setAutoCommit(false);
      Shape s = shape(c, tenant, destination, order, payment, true, true);
      assertThat(s.claim()).isEqualTo("CLAIMED");
      c.commit();
      return s;
    }
  }

  /**
   * What the claim function says for another reservation in its own transaction (then rolled back).
   */
  private String contend(String tenant, String destination, String order, String payment)
      throws SQLException {
    try (Connection c = owner()) {
      c.setAutoCommit(false);
      try {
        return shape(c, tenant, destination, order, payment, false, true).claim();
      } finally {
        c.rollback();
      }
    }
  }

  private long activeClaims(String order, String payment) throws SQLException {
    try (Connection c = owner()) {
      return count(
          c,
          "select count(*) from fuzegate.refund_target_claims where released_at is null"
              + " and key_value in (?, ?)",
          order,
          payment);
    }
  }

  /** AT-P2-02a: sharing the order alone blocks, whatever the payment. */
  @Test
  @Tag("AT-P2-02a")
  void aSecondReservationNamingTheSameOrderIsBlocked() throws Exception {
    String order = id("order");
    String payment = id("pay");
    committed(ACME, D1, order, payment);
    assertThat(contend(ACME, D1, order, id("pay"))).isEqualTo("BLOCKED");
    assertThat(activeClaims(order, payment)).as("only the holder's two claims").isEqualTo(2);
  }

  /** AT-P2-02b: sharing the payment alone blocks, whatever the order; nothing of it remains. */
  @Test
  @Tag("AT-P2-02b")
  void aSecondReservationNamingTheSamePaymentIsBlocked() throws Exception {
    String order = id("order");
    String payment = id("pay");
    String otherOrder = id("order");
    committed(ACME, D1, order, payment);
    assertThat(contend(ACME, D1, otherOrder, payment)).isEqualTo("BLOCKED");
    try (Connection c = owner()) {
      assertThat(
              count(
                  c,
                  "select count(*) from fuzegate.refund_target_claims where key_value = ?",
                  otherOrder))
          .as("the contender's own ORDER claim was rolled back with it")
          .isZero();
    }
    assertThat(activeClaims(order, payment)).isEqualTo(2);
  }

  /** AT-P2-02c: another registered destination is a different key (genuine control). */
  @Test
  @Tag("AT-P2-02c")
  void theSameIdentifiersAtAnotherDestinationAreNotBlocked() throws Exception {
    String order = id("order");
    String payment = id("pay");
    committed(ACME, D1, order, payment);
    assertThat(contend(ACME, D1, order, payment)).as("positive control").isEqualTo("BLOCKED");
    assertThat(contend(ACME, D2, order, payment)).isEqualTo("CLAIMED");
    assertThat(contend(ACME, D1, id("order"), id("pay")))
        .as("unrelated target")
        .isEqualTo("CLAIMED");
  }

  /** AT-P2-02d: another tenant is a different key and learns nothing from the answer. */
  @Test
  @Tag("AT-P2-02d")
  @Tag("TINV-04")
  void anotherTenantIsNotBlockedAndLearnsNothing() throws Exception {
    String order = id("order");
    String payment = id("pay");
    committed(ACME, D1, order, payment);
    assertThat(contend(ACME, D1, order, payment))
        .as("same tenant: positive control")
        .isEqualTo("BLOCKED");
    String foreign = contend(GLOBEX, D1, order, payment);
    assertThat(foreign).isEqualTo("CLAIMED").doesNotContain(ACME).doesNotContain(order);
  }

  private static int waiting(Connection watch) throws SQLException {
    return (int)
        count(
            watch,
            "select count(*) from pg_stat_activity where datname = current_database()"
                + " and wait_event_type = 'Lock' and query like '%claim_refund_targets%'");
  }

  private static void awaitContender(Connection watch) throws Exception {
    Instant deadline = Instant.now().plusSeconds(20);
    while (waiting(watch) == 0) {
      assertThat(Instant.now()).as("the contender never waited on the lock").isBefore(deadline);
      Thread.sleep(25);
    }
  }

  /**
   * AT-P2-03a: the unique index alone closes the race. These two transactions share no budget
   * account, so only the claim keys can serialize them: the contender is observed waiting, then is
   * BLOCKED when the holder commits, and succeeds when a holder rolls back. A different key is
   * unaffected meanwhile.
   */
  @Test
  @Tag("AT-P2-03a")
  void theUniqueIndexAloneSerializesConcurrentClaimsOfOneKey() throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try (Connection a = owner();
        Connection b = owner();
        Connection watch = owner()) {
      a.setAutoCommit(false);
      b.setAutoCommit(false);
      String order = id("order");
      String payment = id("pay");
      Shape holder = shape(a, ACME, D1, order, payment, true, true);
      assertThat(holder.claim()).isEqualTo("CLAIMED");

      Future<String> contender =
          pool.submit(() -> shape(b, ACME, D1, order, payment, false, true).claim());
      awaitContender(watch);
      assertThat(contender.isDone()).as("still waiting for the uncommitted holder").isFalse();
      // A different key is not delayed by the waiting contender.
      Instant started = Instant.now();
      assertThat(contend(ACME, D1, id("order"), id("pay"))).isEqualTo("CLAIMED");
      assertThat(Duration.between(started, Instant.now())).isLessThan(Duration.ofSeconds(1));

      a.commit();
      assertThat(contender.get(10, TimeUnit.SECONDS)).isEqualTo("BLOCKED");
      b.rollback();
      assertThat(activeClaims(order, payment)).isEqualTo(2);
    } finally {
      pool.shutdownNow();
    }

    // The holder rolls back instead: the contender then succeeds.
    ExecutorService pool2 = Executors.newFixedThreadPool(1);
    try (Connection a = owner();
        Connection b = owner();
        Connection watch = owner()) {
      a.setAutoCommit(false);
      b.setAutoCommit(false);
      String order = id("order");
      String payment = id("pay");
      assertThat(shape(a, ACME, D1, order, payment, false, true).claim()).isEqualTo("CLAIMED");
      Future<String> contender =
          pool2.submit(() -> shape(b, ACME, D1, order, payment, false, true).claim());
      awaitContender(watch);
      a.rollback();
      assertThat(contender.get(10, TimeUnit.SECONDS)).isEqualTo("CLAIMED");
      b.rollback();
    } finally {
      pool2.shutdownNow();
    }
  }

  /** AT-P2-07a: empty or foreign input is refused, never claimed; nothing is written. */
  @Test
  @Tag("AT-P2-07a")
  void emptyForeignOrRepeatedInputIsRefusedAndWritesNothing() throws Exception {
    Shape old = committed(ACME, D1, id("order"), id("pay"));
    try (Connection c = owner()) {
      c.setAutoCommit(false);
      try {
        Shape s = shape(c, ACME, D1, "order-x", "pay-x", false, false);
        String sql = "select fuzegate.claim_refund_targets(?, ?, ?, ?, ?, ?)";
        assertThat(text(c, sql, s.reservation(), s.action(), ACME, D1, "", "pay-x"))
            .isEqualTo("INVALID");
        assertThat(text(c, sql, s.reservation(), s.action(), ACME, D1, "order-x", ""))
            .isEqualTo("INVALID");
        assertThat(text(c, sql, s.reservation(), s.action(), ACME, "", "order-x", "pay-x"))
            .isEqualTo("INVALID");
        assertThat(text(c, sql, s.reservation(), s.action(), GLOBEX, D1, "order-x", "pay-x"))
            .as("another tenant than the reservation's")
            .isEqualTo("INVALID");
        assertThat(text(c, sql, s.reservation(), "act-other", ACME, D1, "order-x", "pay-x"))
            .as("an action other than the reservation's")
            .isEqualTo("INVALID");
        assertThat(text(c, sql, "rsv-unknown", s.action(), ACME, D1, "order-x", "pay-x"))
            .as("an unknown reservation")
            .isEqualTo("INVALID");
        assertThat(
                count(
                    c,
                    "select count(*) from fuzegate.refund_target_claims where reservation_id = ?",
                    s.reservation()))
            .isZero();
        assertThat(text(c, sql, s.reservation(), s.action(), ACME, D1, "order-x", "pay-x"))
            .isEqualTo("CLAIMED");
        assertThat(text(c, sql, s.reservation(), s.action(), ACME, D1, "order-y", "pay-y"))
            .as("a reservation claims once")
            .isEqualTo("INVALID");
      } finally {
        c.rollback();
      }
    }
    // A reservation created in an EARLIER transaction can no longer be claimed.
    try (Connection c = owner()) {
      c.setAutoCommit(false);
      try {
        assertThat(
                text(
                    c,
                    "select fuzegate.claim_refund_targets(?, ?, ?, ?, ?, ?)",
                    old.reservation(),
                    old.action(),
                    ACME,
                    D1,
                    "order-late",
                    "pay-late"))
            .isEqualTo("INVALID");
      } finally {
        c.rollback();
      }
    }
  }

  /**
   * AT-P2-07b: a claim lock wait is bounded at two seconds and raises SQLSTATE 55P03; the failed
   * transaction leaves nothing and the transaction-local {@code lock_timeout} is back to its
   * previous value, both after a success and after the failure; a later attempt succeeds.
   */
  @Test
  @Tag("AT-P2-07b")
  void aClaimLockWaitIsBoundedAndTheSettingIsRestored() throws Exception {
    String order = id("order");
    String payment = id("pay");
    try (Connection holder = owner();
        Connection waiter = owner()) {
      holder.setAutoCommit(false);
      waiter.setAutoCommit(false);
      assertThat(shape(holder, ACME, D1, order, payment, false, true).claim()).isEqualTo("CLAIMED");
      String before = text(waiter, "show lock_timeout");
      Instant started = Instant.now();
      assertThatThrownBy(() -> shape(waiter, ACME, D1, order, payment, false, true))
          .isInstanceOfSatisfying(
              SQLException.class,
              e -> {
                assertThat(e.getSQLState()).isEqualTo("55P03");
                assertThat(e.getMessage()).contains("refund claim lock wait expired");
              });
      Duration waited = Duration.between(started, Instant.now());
      assertThat(waited)
          .as("about two seconds")
          .isBetween(Duration.ofMillis(1_800), Duration.ofSeconds(8));
      waiter.rollback();
      assertThat(text(waiter, "show lock_timeout"))
          .as("restored after the failure")
          .isEqualTo(before);
      holder.rollback();

      // Restored after a success inside one transaction, too.
      String previous = text(waiter, "show lock_timeout");
      Shape ok = shape(waiter, ACME, D1, order, payment, false, true);
      assertThat(ok.claim()).isEqualTo("CLAIMED");
      assertThat(text(waiter, "show lock_timeout")).isEqualTo(previous);
      waiter.rollback();
    }
    assertThat(activeClaims(order, payment)).as("nothing partial survives").isZero();
  }

  /** AT-P2-10: privileges, immutability and tenant isolation of the table. */
  @Test
  @Tag("AT-P2-10")
  @Tag("INV-02")
  void onlyTheBrokerMayExecuteTheWriterNoRoleHoldsTablePrivilegesAndClaimsAreImmutable()
      throws Exception {
    List<String> helpers =
        List.of(
            "fuzegate.assert_no_unresolved_refund_reservations()",
            "fuzegate.release_refund_target_claims()",
            "fuzegate.check_refund_claims_complete()",
            "fuzegate.check_refund_claim_update()");
    try (Connection c = owner()) {
      for (DbRole role : DbRole.values()) {
        if (role == DbRole.MIGRATOR) {
          continue;
        }
        assertThat(
                text(
                    c,
                    "select has_function_privilege(?, ?, 'EXECUTE')",
                    role.roleName(),
                    CLAIM_FUNCTION))
            .as("claim writer: " + role)
            .isEqualTo(role == DbRole.BROKER ? "t" : "f");
        for (String helper : helpers) {
          assertThat(
                  text(
                      c, "select has_function_privilege(?, ?, 'EXECUTE')", role.roleName(), helper))
              .as(helper + " for " + role)
              .isEqualTo("f");
        }
        for (String privilege : List.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")) {
          assertThat(
                  text(
                      c,
                      "select has_table_privilege(?, 'fuzegate.refund_target_claims', ?)",
                      role.roleName(),
                      privilege))
              .as(privilege + " for " + role)
              .isEqualTo("f");
        }
      }
      assertThat(
              count(
                  c,
                  "select count(*) from pg_proc p, aclexplode(p.proacl) a where p.proname in"
                      + " ('claim_refund_targets', 'assert_no_unresolved_refund_reservations',"
                      + " 'release_refund_target_claims', 'check_refund_claims_complete',"
                      + " 'check_refund_claim_update') and a.grantee = 0"))
          .as("PUBLIC holds nothing")
          .isZero();
    }
    // The broker cannot touch the table directly, and learns nothing from the writer on bad input.
    try (Connection broker = db.connect(DbRole.BROKER, database)) {
      assertThatThrownBy(() -> exec(broker, "select count(*) from fuzegate.refund_target_claims"))
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("42501"));
      assertThatThrownBy(
              () ->
                  exec(
                      broker,
                      "insert into fuzegate.refund_target_claims (reservation_id, key_kind,"
                          + " action_id, tenant_id, destination_id, key_value) values ('r', 'ORDER',"
                          + " 'a', 't', 'd', 'k')"))
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("42501"));
      assertThat(
              text(
                  broker,
                  "select fuzegate.claim_refund_targets('rsv-none', 'act-none', 'tenant-acme', 'd', 'o', 'p')"))
          .isEqualTo("INVALID");
    }
    // Immutability: only the single release, never a delete.
    Shape held = committed(ACME, D1, id("order"), id("pay"));
    try (Connection c = owner()) {
      assertThatThrownBy(
              () ->
                  exec(
                      c,
                      "update fuzegate.refund_target_claims set key_value = 'other' where"
                          + " reservation_id = ?",
                      held.reservation()))
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("23514"));
      assertThatThrownBy(
              () ->
                  exec(
                      c,
                      "delete from fuzegate.refund_target_claims where reservation_id = ?",
                      held.reservation()))
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("42501"));
      assertThatThrownBy(() -> exec(c, "truncate fuzegate.refund_target_claims"))
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("42501"));
      // The claims end through the reservation's own resolution, once.
      RefundFixtures.release(c, held);
      assertThatThrownBy(
              () ->
                  exec(
                      c,
                      "update fuzegate.refund_target_claims set released_at = now(),"
                          + " release_reason = 'RELEASED' where reservation_id = ? and key_kind ="
                          + " 'ORDER'",
                      held.reservation()))
          .as("a claim is released once")
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("23514"));
    }
  }

  /**
   * AT-P2-08a: omission cannot commit. A refund reservation without its claims, with only one, or
   * with a claim at another destination than its ledger entry is refused at commit; the complete
   * one commits. Release follows the reservation's resolution, and HELD_UNKNOWN keeps the claims.
   */
  @Test
  @Tag("AT-P2-08a")
  @Tag("AT-BUD-05")
  void aRefundReservationCommitsOnlyWithItsTwoClaimsAndReleasesThemWithItsResolution()
      throws Exception {
    String order = id("order");
    String payment = id("pay");
    // No claims at all.
    try (Connection c = owner()) {
      c.setAutoCommit(false);
      Shape omitted = shape(c, ACME, D1, id("order"), id("pay"), true, false);
      assertThatThrownBy(c::commit)
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("23514"));
      c.rollback();
      try (Connection check = owner()) {
        assertThat(
                count(
                    check,
                    "select count(*) from fuzegate.reservations where reservation_id = ?",
                    omitted.reservation()))
            .isZero();
      }
    }
    // Claims at another destination than the ledger entry's.
    try (Connection c = owner()) {
      c.setAutoCommit(false);
      Shape s = shape(c, ACME, D1, id("order"), id("pay"), true, false);
      assertThat(
              text(
                  c,
                  "select fuzegate.claim_refund_targets(?, ?, ?, ?, ?, ?)",
                  s.reservation(),
                  s.action(),
                  ACME,
                  D2,
                  id("order"),
                  id("pay")))
          .isEqualTo("CLAIMED");
      assertThatThrownBy(c::commit)
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("23514"));
      c.rollback();
    }
    // The complete reservation commits, and its claims are active.
    Shape held = committed(ACME, D1, order, payment);
    assertThat(activeClaims(order, payment)).isEqualTo(2);

    // HELD_UNKNOWN keeps them (an uncertain, post-intent effect).
    String unknownOrder = id("order");
    String unknownPayment = id("pay");
    Shape unknown = committed(ACME, D1, unknownOrder, unknownPayment);
    try (Connection c = owner()) {
      RefundFixtures.makeUnknown(c, unknown);
      assertThat(activeClaims(unknownOrder, unknownPayment)).as("HELD_UNKNOWN").isEqualTo(2);
      assertThat(
              text(
                  c,
                  "select state from fuzegate.reservations where reservation_id = ?",
                  unknown.reservation()))
          .isEqualTo("HELD_UNKNOWN");
    }
    assertThat(contend(ACME, D1, unknownOrder, unknownPayment)).isEqualTo("BLOCKED");

    // Resolution releases both claims in the same statement, and the key is free again.
    try (Connection c = owner()) {
      RefundFixtures.release(c, held);
      assertThat(
              text(
                  c,
                  "select string_agg(distinct release_reason, ',') from"
                      + " fuzegate.refund_target_claims where reservation_id = ? and released_at is"
                      + " not null",
                  held.reservation()))
          .isEqualTo("RELEASED");
    }
    assertThat(activeClaims(order, payment)).isZero();
    assertThat(contend(ACME, D1, order, payment)).as("free after the release").isEqualTo("CLAIMED");
  }
}
