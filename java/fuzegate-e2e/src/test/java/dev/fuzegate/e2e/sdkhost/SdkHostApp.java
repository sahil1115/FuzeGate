package dev.fuzegate.e2e.sdkhost;

import java.time.Clock;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;

/**
 * TEST-ONLY Spring configuration of {@code SdkBrokerHost}. It lives in its own package so that
 * nothing derived from the auto-configuration package (for example a scan of it) can pick up the
 * broker's own configuration: the host registers only the broker's real controller and the
 * harness-built API.
 */
@SpringBootConfiguration
@EnableAutoConfiguration
public class SdkHostApp {

  @Bean
  Clock sdkHostClock() {
    return Clock.systemUTC();
  }
}
