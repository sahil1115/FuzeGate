package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.platform.schema.RequiredSchema;
import dev.fuzegate.supervisor.recovery.RestoreFence;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.verifier.Crypto;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.MigrationState;
import org.flywaydb.core.api.output.ValidateResult;

/** Verifies loaded artifacts, rather than trusting an earlier reactor build's exit status. */
final class RestoreRepairEvidence {
  private static final Pattern MIGRATION = Pattern.compile("V([1-9][0-9]*)__[a-z0-9_]+\\.sql");

  /**
   * Migrations this evidence must find applied: the V18 restore fence and the V19/V20 tenant work.
   */
  private static final List<Integer> REQUIRED_APPLIED = List.of(18, 19, 20);

  private RestoreRepairEvidence() {}

  static void record(B2World world) throws Exception {
    Path root = SdkClients.repository();
    Map<String, Object> hashes = new LinkedHashMap<>();
    for (var item :
        Map.of(RequiredSchema.class, "fuzegate-platform", RestoreFence.class, "fuzegate-supervisor")
            .entrySet()) {
      String resource = item.getKey().getName().replace('.', '/') + ".class";
      try (var stream = item.getKey().getResourceAsStream("/" + resource)) {
        assertThat(stream).isNotNull();
        byte[] loaded = stream.readAllBytes();
        assertThat(loaded)
            .isEqualTo(
                Files.readAllBytes(
                    root.resolve("java/" + item.getValue() + "/target/classes/" + resource)));
        hashes.put(
            resource,
            Map.of(
                "sha256",
                Crypto.sha256Hex(loaded),
                "location",
                item.getKey().getProtectionDomain().getCodeSource().getLocation().toString()));
      }
    }
    Path migrations = root.resolve("java/fuzegate-migrations/src/main/resources/db/migration");
    List<String> sourceVersions = new ArrayList<>();
    try (var files = Files.list(migrations)) {
      for (Path file : files.filter(p -> p.toString().endsWith(".sql")).sorted().toList()) {
        Matcher name = MIGRATION.matcher(file.getFileName().toString());
        assertThat(name.matches()).as("migration file name %s", file.getFileName()).isTrue();
        sourceVersions.add(name.group(1));
        try (var stream =
            RestoreRepairEvidence.class.getResourceAsStream(
                "/db/migration/" + file.getFileName())) {
          assertThat(stream).isNotNull();
          byte[] loaded = stream.readAllBytes();
          assertThat(loaded).isEqualTo(Files.readAllBytes(file));
          hashes.put(file.getFileName().toString(), Crypto.sha256Hex(loaded));
        }
      }
    }
    List<String> expected =
        sourceVersions.stream()
            .mapToInt(Integer::parseInt)
            .sorted()
            .mapToObj(Integer::toString)
            .toList();
    // The source inventory must be contiguous from V1, so its highest version is the schema.
    for (int i = 0; i < expected.size(); i++) {
      assertThat(expected.get(i)).isEqualTo(Integer.toString(i + 1));
    }
    String newest = expected.getLast();

    // Read the constant from the loaded class: a direct reference is inlined at compile time and
    // would compare a stale copy compiled into this test rather than the platform jar under test.
    String required = (String) RequiredSchema.class.getField("VERSION").get(null);
    assertThat(required).isEqualTo(newest);

    // Flyway's own validation of applied checksums against the loaded migration resources, with
    // the migration job's configuration. A pending, missing or changed migration fails it.
    Flyway flyway =
        Flyway.configure()
            .dataSource(world.dataSource(DbRole.MIGRATOR))
            .schemas("fuzegate")
            .defaultSchema("fuzegate")
            .createSchemas(false)
            .locations("classpath:db/migration")
            .validateMigrationNaming(true)
            .outOfOrder(false)
            .cleanDisabled(true)
            .load();
    ValidateResult validation = flyway.validateWithResult();
    assertThat(validation.validationSuccessful)
        .as("Flyway validation: %s", validation.getAllErrorMessages())
        .isTrue();
    List<String> resolved = new ArrayList<>();
    for (MigrationInfo info : flyway.info().all()) {
      assertThat(info.getState()).as("V%s", info.getVersion()).isEqualTo(MigrationState.SUCCESS);
      resolved.add(info.getVersion().getVersion());
    }
    assertThat(resolved).isEqualTo(expected);
    assertThat(flyway.info().current().getVersion().getVersion()).isEqualTo(required);

    List<String> applied = new ArrayList<>();
    for (Map<String, Object> row :
        world.query(
            "select version from fuzegate.flyway_schema_history"
                + " where version is not null and success order by installed_rank")) {
      applied.add((String) row.get("version"));
    }
    assertThat(applied).isEqualTo(expected);
    for (int version : REQUIRED_APPLIED) {
      assertThat(
              world.single(
                  "select count(*) from fuzegate.flyway_schema_history where version = ? and success",
                  Integer.toString(version)))
          .as("V%d applied exactly once", version)
          .isEqualTo(1);
    }
    hashes.put("requiredSchema", required);
    hashes.put("flywayValidation", "SUCCESS");
    hashes.put(
        "applied",
        world.query(
            "select version, checksum, success from fuzegate.flyway_schema_history order by installed_rank"));
    world.evidence("loaded-restore-artifacts", hashes);
    // A consumer finds the evidence in this world's own attempt directory (never a shared file).
    Path written = world.evidenceDirectory().orElseThrow().resolve("loaded-restore-artifacts.json");
    assertThat(Files.readString(written)).contains("\"requiredSchema\" : \"" + required + "\"");
  }
}
