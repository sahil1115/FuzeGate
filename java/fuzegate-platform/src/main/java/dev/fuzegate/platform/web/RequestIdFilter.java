package dev.fuzegate.platform.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Assigns every request a correlation ID for logs and responses. A caller-supplied {@code
 * X-Request-Id} is accepted only if it is a short token of safe characters; anything else is
 * replaced, so callers cannot inject log content. The ID is for correlation only and carries no
 * authority.
 */
public final class RequestIdFilter extends OncePerRequestFilter implements Ordered {

  public static final String HEADER = "X-Request-Id";
  public static final String MDC_KEY = "request_id";
  public static final String ATTRIBUTE = RequestIdFilter.class.getName() + ".requestId";

  private static final Pattern SAFE_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String requestId = resolve(request.getHeader(HEADER));
    request.setAttribute(ATTRIBUTE, requestId);
    response.setHeader(HEADER, requestId);
    MDC.put(MDC_KEY, requestId);
    try {
      chain.doFilter(request, response);
    } finally {
      MDC.remove(MDC_KEY);
    }
  }

  /** Returns the candidate if it is safe, otherwise a fresh random UUID. */
  public static String resolve(String candidate) {
    if (candidate != null && SAFE_ID.matcher(candidate).matches()) {
      return candidate;
    }
    return UUID.randomUUID().toString();
  }

  @Override
  public int getOrder() {
    return Ordered.HIGHEST_PRECEDENCE;
  }
}
