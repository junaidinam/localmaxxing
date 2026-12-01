"""Host-owned authorization gateway for generated Python applications."""

from __future__ import annotations

import base64
import binascii
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
import threading
from typing import Final


MAX_GATEWAY_REQUEST_BYTES: Final = 16 * 1024 * 1024
MAX_GATEWAY_RESPONSE_BYTES: Final = 64 * 1024 * 1024
GATEWAY_BASIC_USERNAME: Final = "localmaxxing"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_SUPPORTED_METHODS = frozenset(
    {"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}
)
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_HOST_ONLY_REQUEST_HEADERS = frozenset(
    {
        "authorization",
        "host",
        "origin",
        "referer",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "sec-fetch-user",
    }
)


class GeneratedAppGatewayError(ValueError):
    """A typed host-gateway startup or forwarding failure."""

    def __init__(self, reason: str, *, field: str = "") -> None:
        self.reason = reason
        self.field = field
        super().__init__(reason if not field else f"{reason}: {field}")


class GeneratedAppLoopbackGateway:
    """Authenticate one public loopback origin and proxy to one child port."""

    def __init__(
        self,
        *,
        bind_host: str,
        public_port: int,
        backend_host: str,
        backend_port: int,
        token: str,
        session_id: str,
    ) -> None:
        if bind_host != "127.0.0.1" or backend_host != "127.0.0.1":
            raise GeneratedAppGatewayError("loopback_host_required", field="host")
        if type(public_port) is not int or not 1 <= public_port <= 65_535:
            raise GeneratedAppGatewayError("invalid_gateway_port", field="public_port")
        if type(backend_port) is not int or not 1 <= backend_port <= 65_535:
            raise GeneratedAppGatewayError("invalid_gateway_port", field="backend_port")
        if public_port == backend_port:
            raise GeneratedAppGatewayError("distinct_gateway_port_required", field="backend_port")
        if not isinstance(token, str) or not 32 <= len(token) <= 256:
            raise GeneratedAppGatewayError("invalid_gateway_token", field="token")
        if not isinstance(session_id, str) or not session_id:
            raise GeneratedAppGatewayError("invalid_gateway_session", field="session_id")
        self.public_origin = f"http://{bind_host}:{public_port}"
        self.expected_host = f"{bind_host}:{public_port}"
        self.backend_host = backend_host
        self.backend_port = backend_port
        self._token = token
        self.realm = f"LocalMaxxing Generated App {session_id}"
        try:
            self._server = _GeneratedAppGatewayServer(
                (bind_host, public_port), _GeneratedAppGatewayHandler, self
            )
        except OSError as exc:
            raise GeneratedAppGatewayError(
                "gateway_bind_failed", field="public_port"
            ) from exc
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            raise GeneratedAppGatewayError("gateway_already_started")
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="localmaxxing-generated-app-gateway",
            daemon=True,
        )
        self._thread.start()

    def close(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join(timeout=3)
            self._thread = None
        self._server.server_close()

    def authorized(self, value: str | None) -> bool:
        if not isinstance(value, str) or len(value) > 1024:
            return False
        if value.startswith("Bearer "):
            candidate = value[7:]
            return bool(candidate) and secrets.compare_digest(candidate, self._token)
        if not value.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(value[6:], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return False
        username, separator, password = decoded.partition(":")
        return (
            separator == ":"
            and secrets.compare_digest(username, GATEWAY_BASIC_USERNAME)
            and secrets.compare_digest(password, self._token)
        )


class _GeneratedAppGatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        gateway: GeneratedAppLoopbackGateway,
    ) -> None:
        self.gateway = gateway
        super().__init__(address, handler)


class _GeneratedAppGatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LocalMaxxingGeneratedAppGateway/1"

    def do_GET(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def do_OPTIONS(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()

    def do_PATCH(self) -> None:
        self._handle()

    def do_DELETE(self) -> None:
        self._handle()

    def _handle(self) -> None:
        gateway = self._gateway
        if self.command not in _SUPPORTED_METHODS:
            self._reject(405, "method_not_allowed")
            return
        if self.path.startswith("//") or not self.path.startswith("/") or "\\" in self.path:
            self._reject(400, "invalid_request_target")
            return
        if self.headers.get("Host") != gateway.expected_host:
            self._reject(421, "host_rejected")
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin != gateway.public_origin:
            self._reject(403, "origin_rejected")
            return
        referer = self.headers.get("Referer")
        if referer is not None and not (
            referer == gateway.public_origin or referer.startswith(gateway.public_origin + "/")
        ):
            self._reject(403, "origin_rejected")
            return
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if fetch_site is not None and fetch_site not in {"none", "same-origin"}:
            self._reject(403, "origin_rejected")
            return
        has_same_origin_evidence = (
            origin == gateway.public_origin
            or (
                referer is not None
                and (
                    referer == gateway.public_origin
                    or referer.startswith(gateway.public_origin + "/")
                )
            )
            or fetch_site == "same-origin"
        )
        if not has_same_origin_evidence:
            self._reject(403, "origin_required")
            return
        if self.command not in _SAFE_METHODS and origin != gateway.public_origin:
            self._reject(403, "origin_required")
            return
        if not gateway.authorized(self.headers.get("Authorization")):
            self._reject(
                401,
                "authorization_required",
                extra_headers=(("WWW-Authenticate", f'Basic realm="{gateway.realm}"'),),
            )
            return
        try:
            body = self._request_body()
            status, reason, headers, response_body = self._forward(body)
        except GeneratedAppGatewayError as exc:
            status = 413 if exc.reason == "gateway_request_too_large" else 502
            self._reject(status, exc.reason)
            return
        self.send_response(status, reason)
        for name, value in headers:
            lowered = name.casefold()
            if lowered in _HOP_BY_HOP_HEADERS or lowered in {
                "content-length", "server", "date", "www-authenticate"
            }:
                continue
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(response_body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD" and response_body:
            self.wfile.write(response_body)

    @property
    def _gateway(self) -> GeneratedAppLoopbackGateway:
        return self.server.gateway  # type: ignore[attr-defined, no-any-return]

    def _request_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding") is not None:
            raise GeneratedAppGatewayError("gateway_transfer_encoding_rejected")
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise GeneratedAppGatewayError("gateway_content_length_invalid") from exc
        if length < 0 or length > MAX_GATEWAY_REQUEST_BYTES:
            raise GeneratedAppGatewayError("gateway_request_too_large")
        body = self.rfile.read(length)
        if len(body) != length:
            raise GeneratedAppGatewayError("gateway_request_body_incomplete")
        return body

    def _forward(
        self, body: bytes
    ) -> tuple[int, str | None, list[tuple[str, str]], bytes]:
        gateway = self._gateway
        headers: dict[str, str] = {}
        for name, value in self.headers.items():
            lowered = name.casefold()
            if lowered in _HOP_BY_HOP_HEADERS or lowered in _HOST_ONLY_REQUEST_HEADERS:
                continue
            if lowered in {"content-length", "expect"}:
                continue
            headers[name] = value
        headers["Host"] = f"{gateway.backend_host}:{gateway.backend_port}"
        if body:
            headers["Content-Length"] = str(len(body))
        connection = http.client.HTTPConnection(
            gateway.backend_host, gateway.backend_port, timeout=30
        )
        try:
            connection.request(self.command, self.path, body=body or None, headers=headers)
            response = connection.getresponse()
            data = response.read(MAX_GATEWAY_RESPONSE_BYTES + 1)
            if len(data) > MAX_GATEWAY_RESPONSE_BYTES:
                raise GeneratedAppGatewayError("gateway_response_too_large")
            return response.status, response.reason, response.getheaders(), data
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            raise GeneratedAppGatewayError("gateway_backend_unavailable") from exc
        finally:
            connection.close()

    def _reject(
        self,
        status: int,
        reason: str,
        *,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        data = (reason + "\n").encode("ascii")
        self.send_response(status)
        for name, value in extra_headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def log_message(self, _format: str, *_args: object) -> None:
        return


__all__ = [
    "GATEWAY_BASIC_USERNAME",
    "GeneratedAppGatewayError",
    "GeneratedAppLoopbackGateway",
]
