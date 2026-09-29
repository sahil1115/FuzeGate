package dev.fuzegate.broker.idempotency;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.domain.idempotency.IdempotencyClaim;
import dev.fuzegate.domain.idempotency.IdempotencyRecord;
import dev.fuzegate.domain.idempotency.IdempotencyRecords;
import dev.fuzegate.domain.idempotency.IdempotencyRetention;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.PostgresFixture;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * The idempotency store against real PostgreSQL as the broker role: same key + same request returns
 * the existing operation, same key + different request conflicts, scopes never collide across
 * workloads, a concurrent first use converges on one action and one downstream key, and the
 * downstream key is persisted before anything could send it.
 */
@Tag("AT-RECON-03")
@Tag("AT-RECON-01")
class JdbcIdempotencyStoreIT {

  private static final IdempotencyRetention RETENTION =
      new IdempotencyRetention(Duration.ofDays(7));
  private static final Digest DIGEST_A = new Digest("sha256:" + "a".repeat(64));
  private static final Digest DIGEST_B = new Digest("sha256:" + "b".repeat(64));

  private final PostgresFixture db = PostgresFixture.shared();
  private final JdbcIdempotencyStore store =
      new JdbcIdempotencyStore(
          new DriverManagerDataSource(
              db.jdbcUrl(PostgresFixture.DATABASE),
              DbRole.BROKER.roleName(),
              db.password(DbRole.BROKER)),
          new SecureRandom());

  private static IdempotencyScope scope(String workload, String key) {
    return new IdempotencyScope(
        new TenantId("tenant-acme"),
        new PrincipalId("user-support-lead-01"),
        new WorkloadId(workload),
        Operation.REFUND_CREATE,
        new IdempotencyKey(key));
  }

  private static RequestId request() {
    return new RequestId("req-" + UUID.randomUUID());
  }

  @Test
  void sameKeySameRequestReturnsTheExistingOperation() {
    IdempotencyScope scope = scope("wl-support-a", "idem-" + UUID.randomUUID());
    IdempotencyClaim first = store.claim(scope, request(), DIGEST_A, RETENTION);
    assertThat(first).isInstanceOf(IdempotencyClaim.Created.class);
    IdempotencyRecord created = ((IdempotencyClaim.Created) first).record();
    assertThat(created.resendDeadline())
        .isEqualTo(created.createdAt().plus(RETENTION.resendWindow()));
    assertThat(created.expiresAt()).isEqualTo(created.createdAt().plus(RETENTION.retention()));
    assertThat(created.resendAllowed(Instant.now())).isTrue();

    // A retry, even under a new request id (e.g. a restarted agent), gets the same operation.
    IdempotencyClaim again = store.claim(scope, request(), DIGEST_A, RETENTION);
    assertThat(again).isEqualTo(new IdempotencyClaim.Existing(created));
  }

  @Test
  void sameKeyDifferentMaterialRequestConflicts() {
    IdempotencyScope scope = scope("wl-support-a", "idem-" + UUID.randomUUID());
    assertThat(store.claim(scope, request(), DIGEST_A, RETENTION))
        .isInstanceOf(IdempotencyClaim.Created.class);
    assertThat(store.claim(scope, request(), DIGEST_B, RETENTION))
        .isEqualTo(new IdempotencyClaim.Conflict());
  }

  @Test
  void keysAreScopedByActionIdentityNotJustTenant() {
    String key = "idem-" + UUID.randomUUID();
    IdempotencyClaim a = store.claim(scope("wl-support-a", key), request(), DIGEST_A, RETENTION);
    IdempotencyClaim b = store.claim(scope("wl-support-b", key), request(), DIGEST_B, RETENTION);
    assertThat(a).isInstanceOf(IdempotencyClaim.Created.class);
    assertThat(b).isInstanceOf(IdempotencyClaim.Created.class);
    IdempotencyRecord ra = ((IdempotencyClaim.Created) a).record();
    IdempotencyRecord rb = ((IdempotencyClaim.Created) b).record();
    assertThat(ra.action()).isNotEqualTo(rb.action());
    assertThat(ra.downstreamKey()).isNotEqualTo(rb.downstreamKey());
  }

  @Test
  void concurrentFirstUsesConvergeOnOneActionAndOneDownstreamKey() throws Exception {
    IdempotencyScope scope = scope("wl-support-a", "idem-race-" + UUID.randomUUID());
    int racers = 8;
    CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(racers);
    try {
      List<Future<IdempotencyClaim>> claims = new ArrayList<>();
      for (int i = 0; i < racers; i++) {
        claims.add(
            pool.submit(
                () -> {
                  start.await();
                  return store.claim(scope, request(), DIGEST_A, RETENTION);
                }));
      }
      start.countDown();
      List<IdempotencyRecord> records = new ArrayList<>();
      int created = 0;
      for (Future<IdempotencyClaim> claim : claims) {
        switch (claim.get()) {
          case IdempotencyClaim.Created c -> {
            created++;
            records.add(c.record());
          }
          case IdempotencyClaim.Existing e -> records.add(e.record());
          case IdempotencyClaim.Conflict _ -> throw new AssertionError("unexpected conflict");
        }
      }
      assertThat(created).isEqualTo(1);
      assertThat(records.stream().map(IdempotencyRecord::downstreamKey).distinct()).hasSize(1);
      assertThat(records.stream().map(IdempotencyRecord::action).distinct()).hasSize(1);
    } finally {
      pool.shutdownNow();
    }
    // Losing claims rolled back their actions: exactly one action row exists for the key.
    try (Connection c = db.connect(DbRole.BROKER, PostgresFixture.DATABASE);
        PreparedStatement s =
            c.prepareStatement("select count(*) from fuzegate.actions where idempotency_key = ?")) {
      s.setString(1, scope.key().value());
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        assertThat(rows.getInt(1)).isEqualTo(1);
      }
    }
  }

  @Test
  void theDownstreamKeyIsPersistedAndNeverRegenerated() throws SQLException {
    IdempotencyScope scope = scope("wl-support-a", "idem-" + UUID.randomUUID());
    IdempotencyRecord record =
        ((IdempotencyClaim.Created) store.claim(scope, request(), DIGEST_A, RETENTION)).record();
    // Before any transport attempt, the key is already durable and readable back unchanged.
    assertThat(store.find(scope)).contains(record);
    for (int i = 0; i < 3; i++) {
      assertThat(
              ((IdempotencyClaim.Existing) store.claim(scope, request(), DIGEST_A, RETENTION))
                  .record()
                  .downstreamKey())
          .isEqualTo(record.downstreamKey());
    }
    // Nothing is purged while unexpired and uncertain.
    assertThat(store.purgeExpired(100)).isZero();
    assertThat(store.find(scope)).contains(record);
  }

  @Test
  @Tag("INV-08")
  void theSendPathSeesOnlyCommittedRecordsWithTheDatabaseClock() throws SQLException {
    IdempotencyScope scope = scope("wl-support-a", "idem-" + UUID.randomUUID());
    IdempotencyRecord record =
        ((IdempotencyClaim.Created) store.claim(scope, request(), DIGEST_A, RETENTION)).record();
    IdempotencyRecords.Committed committed = store.committed(scope).orElseThrow();
    assertThat(committed.record()).isEqualTo(record);
    assertThat(committed.readAt()).isAfterOrEqualTo(record.createdAt());
    assertThat(record.resendAllowed(committed.readAt())).isTrue();
    // Another operation under the same caller key is another scope: nothing to use.
    assertThat(
            store.committed(
                new IdempotencyScope(
                    scope.tenant(),
                    scope.principal(),
                    scope.workload(),
                    Operation.CUSTOMER_REPLY,
                    scope.key())))
        .isEmpty();

    // A record written but not yet committed (as mid-claim) is invisible to the send path.
    IdempotencyScope pending = scope("wl-support-a", "idem-" + UUID.randomUUID());
    String actionId = "act-" + UUID.randomUUID();
    try (Connection c = db.connect(DbRole.BROKER, PostgresFixture.DATABASE)) {
      c.setAutoCommit(false);
      try (PreparedStatement action =
              c.prepareStatement(
                  "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
                      + " idempotency_key, request_digest, state) values (?, ?, ?, ?, ?, ?,"
                      + " 'PROPOSED')");
          PreparedStatement insert =
              c.prepareStatement(
                  "insert into fuzegate.idempotency_records (tenant_id, principal_id,"
                      + " workload_id, operation, idempotency_key, request_digest, action_id,"
                      + " downstream_key, created_at, resend_deadline, expires_at) values (?, ?,"
                      + " ?, ?, ?, ?, ?, ?, now(), now() + interval '6 days', now() + interval"
                      + " '8 days')")) {
        action.setString(1, actionId);
        action.setString(2, pending.tenant().value());
        action.setString(3, pending.operation().wire());
        action.setString(4, request().value());
        action.setString(5, pending.key().value());
        action.setString(6, DIGEST_A.value());
        action.executeUpdate();
        insert.setString(1, pending.tenant().value());
        insert.setString(2, pending.principal().value());
        insert.setString(3, pending.workload().value());
        insert.setString(4, pending.operation().wire());
        insert.setString(5, pending.key().value());
        insert.setString(6, DIGEST_A.value());
        insert.setString(7, actionId);
        insert.setString(8, DownstreamKey.generate(new SecureRandom()).value());
        insert.executeUpdate();
        assertThat(store.committed(pending)).isEmpty();
      } finally {
        c.rollback();
      }
    }
    assertThat(store.committed(pending)).isEmpty();
  }
}
