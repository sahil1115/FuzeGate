"""HTTP transport to the broker only.

- One configured origin. The token is sent to it and nowhere else: redirects are never followed
  (an answer 3xx is a :class:`ProtocolError`), and there is no way to call another URL.
- ``https`` only, unless ``allow_insecure_http`` is set for a local test deployment.
- Bounded answers (the contract's 256 KiB document limit) and a timeout on every request.
- Failures are classified by whether the request may have reached the broker: before the
  connection is open nothing was sent; after that, the outcome is uncertain.
"""

from __future__ import annotations

import http.client
import ssl
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

from fuzegate_sdk import contract as c
from fuzegate_sdk.errors import ProtocolError

USER_AGENT = "fuzegate-sdk-python/0.1"


@dataclass(frozen=True)
class Answer:
    status: int
    body: bytes


class NotSent(Exception):
    """The request never left: the connection could not be opened."""


class MaybeSent(Exception):
    """The connection was open when the exchange failed: the broker may have the request."""


class Transport(Protocol):
    def send(self, method: str, path: str, token: str, body: bytes | None) -> Answer: ...


class HttpTransport:
    """Standard-library HTTP(S) to one origin. No proxy, cookie, redirect or retry logic here."""

    def __init__(self, base_url: str, *, timeout: float, allow_insecure_http: bool) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise ValueError("base_url must be an https URL of the broker")
        if parts.scheme == "http" and not allow_insecure_http:
            raise ValueError("plain http needs allow_insecure_http=True (local tests only)")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("base_url must not carry credentials, a query or a fragment")
        if parts.path not in ("", "/"):
            raise ValueError("base_url must be the broker origin")
        self._scheme = parts.scheme
        self._host = parts.hostname
        self._port = parts.port
        self._timeout = timeout
        self.origin = f"{parts.scheme}://{parts.netloc}"

    def __repr__(self) -> str:
        return f"HttpTransport(origin={self.origin!r})"

    def _connection(self) -> http.client.HTTPConnection:
        if self._scheme == "https":
            return http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=self._timeout,
                context=ssl.create_default_context(),
            )
        return http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)

    def send(self, method: str, path: str, token: str, body: bytes | None) -> Answer:
        connection = self._connection()
        try:
            try:
                connection.connect()
            except OSError as e:
                raise NotSent(type(e).__name__) from None
            headers = {
                "Authorization": "Bearer " + token,
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            }
            if body is not None:
                headers["Content-Type"] = "application/json"
            try:
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                data = response.read(c.MAX_DOCUMENT_BYTES + 1)
            except (OSError, http.client.HTTPException) as e:
                # Exception text never carries the headers; only the type is kept.
                raise MaybeSent(type(e).__name__) from None
        finally:
            connection.close()
        if 300 <= response.status < 400:
            # Never followed: the credential must not travel to another location.
            raise ProtocolError("REDIRECT_REFUSED", status=response.status)
        if len(data) > c.MAX_DOCUMENT_BYTES:
            raise ProtocolError("DOCUMENT_TOO_LARGE", status=response.status)
        return Answer(response.status, data)
