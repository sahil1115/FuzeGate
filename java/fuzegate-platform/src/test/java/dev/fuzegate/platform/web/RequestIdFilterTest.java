package dev.fuzegate.platform.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.MDC;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class RequestIdFilterTest {

  @Test
  void acceptsSafeCallerIdAndExposesItDuringTheRequestOnly() throws Exception {
    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/actuator/health");
    request.addHeader(RequestIdFilter.HEADER, "trace-01.AB_c");
    MockHttpServletResponse response = new MockHttpServletResponse();
    AtomicReference<String> seenInMdc = new AtomicReference<>();

    new RequestIdFilter()
        .doFilter(
            request,
            response,
            new MockFilterChain() {
              @Override
              public void doFilter(
                  jakarta.servlet.ServletRequest req, jakarta.servlet.ServletResponse res) {
                seenInMdc.set(MDC.get(RequestIdFilter.MDC_KEY));
              }
            });

    assertThat(response.getHeader(RequestIdFilter.HEADER)).isEqualTo("trace-01.AB_c");
    assertThat(seenInMdc.get()).isEqualTo("trace-01.AB_c");
    assertThat(MDC.get(RequestIdFilter.MDC_KEY)).isNull();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "",
        "has space",
        "line\nbreak",
        "json\"quote",
        "${jndi:ldap://x}",
        "ünïcödé",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      })
  void replacesUnsafeCallerIdsWithAGeneratedUuid(String candidate) {
    String resolved = RequestIdFilter.resolve(candidate);
    assertThat(resolved).isNotEqualTo(candidate);
    assertThat(UUID.fromString(resolved)).isNotNull();
  }

  @Test
  void generatesIdWhenAbsent() {
    assertThat(UUID.fromString(RequestIdFilter.resolve(null))).isNotNull();
  }
}
