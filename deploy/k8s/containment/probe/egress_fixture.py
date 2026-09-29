"""Private egress fixture for ENV-CONTAIN (TEST INSTRUMENT, standard library only).

Runs in a disposable Docker container on the kind network, outside the cluster. It stands in for
"the internet", a cloud metadata endpoint (the script's host also answers on 169.254.169.254 via a
route the containment script adds), an HTTP proxy and an external DNS server, so probes never touch
real public targets.

Listens on TCP 80, 443, 3128 (plain HTTP "fixture-ok") and UDP 53 (echoes the query with the
response bit set, which is enough to show that a DNS packet got through).
"""

from __future__ import annotations

import http.server
import socket
import socketserver
import threading


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"fixture-ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        print(f"fixture http {self.client_address[0]} {self.requestline}", flush=True)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve_http(port: int) -> None:
    Server(("0.0.0.0", port), Handler).serve_forever()  # noqa: S104 - disposable fixture


def serve_dns() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 53))  # noqa: S104 - disposable fixture
        while True:
            data, peer = s.recvfrom(512)
            if len(data) >= 12:
                reply = data[:2] + bytes([data[2] | 0x80, data[3]]) + data[4:]
                s.sendto(reply, peer)
                print(f"fixture dns {peer[0]}", flush=True)


def main() -> None:
    for port in (80, 443, 3128):
        threading.Thread(target=serve_http, args=(port,), daemon=True).start()
    serve_dns()


if __name__ == "__main__":
    main()
