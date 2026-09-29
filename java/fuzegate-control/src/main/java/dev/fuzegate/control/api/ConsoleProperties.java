package dev.fuzegate.control.api;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Console session gateway configuration ({@code fuzegate.control.console.*}, Phase 13, ADR-0019).
 * Without an origin the console routes refuse every request; the bearer control API is unaffected.
 *
 * @param origin the one browser origin allowed to use console sessions (https outside DEV/CI;
 *     {@code http://localhost:<port>} or {@code http://127.0.0.1:<port>} in DEV/CI)
 * @param idleTimeout longest time between two requests (default 15 minutes, at most 30)
 * @param maxLifetime longest session lifetime (default 30 minutes, at most 8 hours; the IdP token
 *     expiry and the maximum authentication age bound it further)
 * @param maxSessions most concurrent sessions in this process (default 1,000)
 */
@ConfigurationProperties("fuzegate.control.console")
public record ConsoleProperties(
    String origin, Duration idleTimeout, Duration maxLifetime, Integer maxSessions) {}
