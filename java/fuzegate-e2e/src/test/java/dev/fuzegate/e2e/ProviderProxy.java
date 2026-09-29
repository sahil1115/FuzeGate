package dev.fuzegate.e2e;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * TEST-ONLY network fixture for Checkpoint B2: a loopback TCP proxy in front of the real synthetic
 * provider. Reads (GET) always pass through unchanged; what happens to a write (POST) is the fault
 * under test:
 *
 * <ul>
 *   <li>{@link Mode#PASS}: forwarded;
 *   <li>{@link Mode#DROP_RESPONSE}: forwarded and processed by the provider, then the connection is
 *       closed without the answer (the effect happened, the caller cannot know);
 *   <li>{@link Mode#DROP_REQUEST}: closed after the request arrived, never forwarded (no effect,
 *       the caller cannot know either);
 *   <li>{@link Mode#REDIRECT}: answered 307 to the provider's own URL, never forwarded.
 * </ul>
 *
 * Every request line and what was done with it is recorded, so a test can show what reached the
 * provider.
 */
final class ProviderProxy implements AutoCloseable {

  enum Mode {
    PASS,
    DROP_RESPONSE,
    DROP_REQUEST,
    REDIRECT
  }

  private final ServerSocket server;
  private final URI provider;
  private final ExecutorService pool = Executors.newCachedThreadPool();
  private final List<String> seen = new CopyOnWriteArrayList<>();
  volatile Mode writes = Mode.PASS;

  ProviderProxy(String providerBaseUrl) throws IOException {
    this.provider = URI.create(providerBaseUrl);
    this.server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    pool.execute(this::acceptLoop);
  }

  String baseUrl() {
    return "http://127.0.0.1:" + server.getLocalPort();
  }

  List<String> seen() {
    return List.copyOf(seen);
  }

  private void acceptLoop() {
    while (!server.isClosed()) {
      try {
        Socket client = server.accept();
        pool.execute(() -> handle(client));
      } catch (IOException e) {
        return;
      }
    }
  }

  private void handle(Socket client) {
    try (client) {
      byte[] head = readHead(client.getInputStream());
      if (head.length == 0) {
        return;
      }
      String text = new String(head, StandardCharsets.ISO_8859_1);
      String requestLine = text.substring(0, text.indexOf("\r\n"));
      boolean write = !requestLine.startsWith("GET ");
      Mode mode = write ? writes : Mode.PASS;
      seen.add(mode + " " + requestLine);
      switch (mode) {
        case DROP_REQUEST -> {
          // closed without forwarding: nothing reaches the provider
        }
        case REDIRECT -> {
          String target =
              provider
                  + requestLine.substring(
                      requestLine.indexOf(' ') + 1, requestLine.lastIndexOf(' '));
          client
              .getOutputStream()
              .write(
                  ("HTTP/1.1 307 Temporary Redirect\r\nLocation: "
                          + target
                          + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                      .getBytes(StandardCharsets.ISO_8859_1));
          client.getOutputStream().flush();
        }
        case PASS, DROP_RESPONSE -> {
          try (Socket upstream = new Socket(provider.getHost(), provider.getPort())) {
            OutputStream up = upstream.getOutputStream();
            up.write(withConnectionClose(text).getBytes(StandardCharsets.ISO_8859_1));
            up.flush();
            byte[] response = upstream.getInputStream().readAllBytes();
            if (mode == Mode.PASS) {
              client.getOutputStream().write(response);
              client.getOutputStream().flush();
            }
          }
        }
      }
    } catch (IOException e) {
      seen.add("ERROR " + e.getClass().getSimpleName());
    }
  }

  /** The request head up to the blank line (these requests have no body). */
  private static byte[] readHead(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    int matched = 0;
    int b;
    while ((b = in.read()) != -1) {
      out.write(b);
      matched = (b == "\r\n\r\n".charAt(matched)) ? matched + 1 : (b == '\r' ? 1 : 0);
      if (matched == 4) {
        break;
      }
      if (out.size() > 65_536) {
        throw new IOException("request head too large");
      }
    }
    return out.toByteArray();
  }

  private static String withConnectionClose(String head) {
    StringBuilder out = new StringBuilder();
    for (String line : head.lines().toList()) {
      if (line.isEmpty() || line.toLowerCase(Locale.ROOT).startsWith("connection:")) {
        continue;
      }
      out.append(line).append("\r\n");
    }
    return out.append("Connection: close\r\n\r\n").toString();
  }

  @Override
  public void close() throws IOException {
    server.close();
    pool.shutdownNow();
  }
}
