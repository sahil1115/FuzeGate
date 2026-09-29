package dev.fuzegate.control.api;

import dev.fuzegate.control.console.ConsoleReads;
import dev.fuzegate.control.console.ConsoleSessions;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import dev.fuzegate.platform.config.FuzegateProperties;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the console session gateway (Phase 13, ADR-0019) and fails startup on an unsafe origin: a
 * plain-http origin is accepted only for a loopback host in DEV/CI, and an origin never has a path,
 * query, fragment or user information. The console needs the control API to be configured.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ConsoleProperties.class)
class ConsoleConfiguration {

  /** Security headers on every console response, including errors and unknown routes. */
  static final String CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

  private static final Set<String> LOOPBACK = Set.of("localhost", "127.0.0.1");

  @Bean
  ConsoleGateway consoleGateway(
      ConsoleProperties console,
      ControlProperties control,
      FuzegateProperties platform,
      ControlApi api) {
    if (console.origin() == null) {
      return new ConsoleGateway(Optional.empty());
    }
    if (api.enabled().isEmpty()) {
      throw new IllegalStateException(
          "FG-CFG-CONSOLE: the console needs the control API (human IdP) to be configured");
    }
    String origin = origin(console.origin(), platform.environment());
    ConsoleSessions sessions =
        new ConsoleSessions(
            new ConsoleSessions.Settings(
                Optional.ofNullable(console.idleTimeout()).orElse(Duration.ofMinutes(15)),
                Optional.ofNullable(console.maxLifetime()).orElse(Duration.ofMinutes(30)),
                control.humanMaxAuthAge(),
                Optional.ofNullable(console.maxSessions()).orElse(1_000)));
    return new ConsoleGateway(
        Optional.of(
            new ConsoleGateway.Enabled(
                origin, sessions, new ConsoleReads(api.enabled().get().tx()))));
  }

  @Bean
  FilterRegistrationBean<Filter> consoleSecurityHeaders() {
    FilterRegistrationBean<Filter> registration =
        new FilterRegistrationBean<>(
            (request, response, chain) -> {
              HttpServletResponse http = (HttpServletResponse) response;
              http.setHeader("Content-Security-Policy", CSP);
              http.setHeader("Cache-Control", "no-store");
              http.setHeader("X-Content-Type-Options", "nosniff");
              http.setHeader("X-Frame-Options", "DENY");
              http.setHeader("Referrer-Policy", "no-referrer");
              http.setHeader("Cross-Origin-Resource-Policy", "same-origin");
              chain.doFilter(request, response);
            });
    registration.addUrlPatterns("/console/*");
    registration.setName("consoleSecurityHeaders");
    return registration;
  }

  /** The normalized origin, or a startup failure. */
  static String origin(String raw, DeploymentEnvironment environment) {
    URI uri;
    try {
      uri = new URI(raw);
    } catch (URISyntaxException e) {
      throw invalid();
    }
    String scheme = uri.getScheme();
    String host = uri.getHost();
    if (scheme == null
        || host == null
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null
        || (uri.getRawPath() != null && !uri.getRawPath().isEmpty())) {
      throw invalid();
    }
    boolean https = "https".equals(scheme);
    boolean localHttp =
        "http".equals(scheme)
            && LOOPBACK.contains(host)
            && environment.allowsDevelopmentOnlyFeatures();
    if (!https && !localHttp) {
      throw new IllegalStateException(
          "FG-CFG-CONSOLE-ORIGIN: the console origin must be https (plain http only for a"
              + " loopback host in DEV/CI)");
    }
    return scheme + "://" + host + (uri.getPort() == -1 ? "" : ":" + uri.getPort());
  }

  private static IllegalStateException invalid() {
    return new IllegalStateException(
        "FG-CFG-CONSOLE-ORIGIN: the console origin must be scheme://host[:port] only");
  }
}
