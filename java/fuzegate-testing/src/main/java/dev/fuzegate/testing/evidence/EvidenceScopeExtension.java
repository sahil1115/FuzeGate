package dev.fuzegate.testing.evidence;

import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

/**
 * TEST-ONLY: brackets each test class and test method with an {@link EvidenceArchive} scope, so
 * evidence written during a test is sealed with that test's real outcome (COMPLETE, or PARTIAL with
 * the failure). Its after-callbacks run after the test's own {@code @AfterEach}/{@code @AfterAll}
 * methods. An attempt that is never sealed (the JVM was killed) keeps no manifest and is reported
 * as incomplete. Registered by service-loader autodetection in the modules that enable it.
 */
public final class EvidenceScopeExtension
    implements BeforeAllCallback, AfterAllCallback, BeforeEachCallback, AfterEachCallback {

  @Override
  public void beforeAll(ExtensionContext context) {
    EvidenceArchive.enterScope(context.getUniqueId());
  }

  @Override
  public void afterAll(ExtensionContext context) throws Exception {
    EvidenceArchive.exitScope(context.getUniqueId(), context.getExecutionException().orElse(null));
  }

  @Override
  public void beforeEach(ExtensionContext context) {
    EvidenceArchive.enterScope(context.getUniqueId());
  }

  @Override
  public void afterEach(ExtensionContext context) throws Exception {
    EvidenceArchive.exitScope(context.getUniqueId(), context.getExecutionException().orElse(null));
  }
}
