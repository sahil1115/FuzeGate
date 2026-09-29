package dev.fuzegate.broker;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * INV-02 / AT-MED-03: the broker cannot reach protected systems itself. Adapters (including the
 * refund adapter and the constrained transport), the synthetic provider and development tooling are
 * not on its classpath, so no code path in the broker can hold or use the provider credential.
 */
@Tag("INV-02")
@Tag("AT-MED-03")
@Tag("AT-CRED-02")
class BrokerClasspathTest {

  @Test
  void adaptersProviderAndDevToolsAreAbsent() {
    for (String name :
        new String[] {
          "dev.fuzegate.adapters.support.SupportReadAdapter",
          "dev.fuzegate.adapters.payments.RefundAdapter",
          "dev.fuzegate.adapters.transport.ConstrainedTransport",
          "dev.fuzegate.provider.ProviderApplication",
          "dev.fuzegate.devtools.DevFixtures",
          "dev.fuzegate.executor.ExecutorApplication",
          // Phase 8 (AT-CRED-02): the credential providers and the dispatcher exist only in the
          // executor process.
          "dev.fuzegate.executor.credential.CredentialProvider",
          "dev.fuzegate.executor.credential.DevelopmentFileCredentialProvider",
          "dev.fuzegate.executor.credential.LeasedCredentialProvider",
          "dev.fuzegate.executor.dispatch.RefundDispatcher"
        }) {
      assertThatThrownBy(() -> Class.forName(name))
          .as(name)
          .isInstanceOf(ClassNotFoundException.class);
    }
  }
}
