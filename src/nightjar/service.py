"""Read-only mission validation service for the ATAK Phase 0 experiment.

This module deliberately imports only the schema, the policy engine, and the
hashing helpers. It does not import ``approval``, ``authorization``, ``replay``,
or any executor, so no code path here can issue an approval or cause execution.

``tests/test_service.py`` asserts that property against the module source.

Transport is plain HTTP bound to loopback. Phase 0 reaches the service from an
Android device through ``adb reverse tcp:8787 tcp:8787``; TLS is out of scope
until the prototype leaves USB.
"""

from __future__ import annotations

import io
import json
import socket
import threading
import time
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from pydantic import ValidationError

from nightjar.models import Mission
from nightjar.policy import PolicyEngine, PolicyLimits
from nightjar.security import mission_sha256, policy_sha256

SERVICE_VERSION = "0.1.0-phase0"
VALIDATE_PATH = "/v1/missions/validate"
MAX_REQUEST_BYTES = 64 * 1024
MAX_CONNECTIONS = 16
REQUEST_DEADLINE_SECONDS = 10.0
LOOPBACK_HOST = "127.0.0.1"
DEFAULT_PORT = 8787

# Constants, not computed values. This service has no path that can emit
# anything else for these fields.
AUTHORIZATION_STATUS = "REQUIRED_NOT_GRANTED"
EXECUTION_STATUS = "NOT_AVAILABLE_IN_THIS_SERVICE"


def validate_mission_payload(
    payload: Any,
    limits: PolicyLimits | None = None,
) -> tuple[int, dict[str, Any]]:
    """Validate a mission proposal and return an (HTTP status, body) pair.

    Pure function: no I/O, no state, no side effects. The HTTP layer below is a
    thin wrapper so this can be exercised directly from tests.
    """

    active_limits = limits or PolicyLimits()

    if not isinstance(payload, dict) or "mission" not in payload:
        return 422, {
            "service_version": SERVICE_VERSION,
            "error": "schema",
            "reasons": ["Request body must be an object containing a 'mission' key."],
            "authorization": AUTHORIZATION_STATUS,
            "execution": EXECUTION_STATUS,
        }

    try:
        mission = Mission.model_validate(payload["mission"])
    except ValidationError as exc:
        return 422, {
            "service_version": SERVICE_VERSION,
            "error": "schema",
            "reasons": [
                f"{'.'.join(str(part) for part in error['loc']) or 'mission'}: {error['msg']}"
                for error in exc.errors()
            ],
            "policy_limits": asdict(active_limits),
            "authorization": AUTHORIZATION_STATUS,
            "execution": EXECUTION_STATUS,
        }

    decision = PolicyEngine(active_limits).evaluate(mission)

    return 200, {
        "service_version": SERVICE_VERSION,
        "approved": decision.approved,
        "reasons": list(decision.reasons),
        "mission_sha256": mission_sha256(mission),
        "policy_sha256": policy_sha256(active_limits),
        "policy_limits": asdict(active_limits),
        "normalized_mission": mission.model_dump(mode="json"),
        "authorization": AUTHORIZATION_STATUS,
        "execution": EXECUTION_STATUS,
    }


class _DeadlineSocket(io.RawIOBase):
    """Bound socket I/O by one absolute deadline per request.

    A plain socket timeout restarts on every received byte, so a client could
    trickle a request forever. Each operation here gets only the time left.
    """

    def __init__(self, connection: socket.socket) -> None:
        self._connection = connection
        self.start_request()

    def start_request(self) -> None:
        """Start the clock. Idle time before the next request counts against it."""
        self._receive_by = time.monotonic() + REQUEST_DEADLINE_SECONDS
        # A client that never reads its response must not hold the worker either.
        self._respond_by = self._receive_by + REQUEST_DEADLINE_SECONDS

    def _limit(self, deadline: float) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Request deadline exceeded")
        self._connection.settimeout(remaining)

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        self._limit(self._receive_by)
        return self._connection.recv_into(buffer)

    def write(self, data: Any) -> int:
        self._limit(self._respond_by)
        self._connection.sendall(data)
        return len(data)


class ValidationRequestHandler(BaseHTTPRequestHandler):
    """Serves exactly one route. Everything else fails closed."""

    server_version = f"nightjar-validate/{SERVICE_VERSION}"
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        # Replaces the inherited streams, which have no overall deadline.
        self.connection = self.request
        self._stream = _DeadlineSocket(self.connection)
        self.rfile = io.BufferedReader(self._stream)
        self.wfile = self._stream

    def handle_one_request(self) -> None:
        # The base class closes the connection without a response on TimeoutError.
        self._stream.start_request()
        super().handle_one_request()

    def _respond(self, status: int, body: dict[str, Any]) -> None:
        encoded = json.dumps(body).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        # The map client is served from file:// or another local port. The
        # service is loopback-bound, read-only, and stateless, so a permissive
        # origin costs nothing here. Revisit if it ever binds a real interface.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)

    def _refuse_body(self, status: int, error: str, reason: str) -> None:
        """Refuse unread or untrusted body bytes. The connection must not be reused."""
        self.close_connection = True
        self._respond(
            status,
            {
                "service_version": SERVICE_VERSION,
                "error": error,
                "reasons": [reason],
                "authorization": AUTHORIZATION_STATUS,
                "execution": EXECUTION_STATUS,
            },
        )

    def _read_body(self) -> bytes | None:
        """Read one bounded body, or send a refusal and return None.

        Every handler calls this before its own response. Unread body bytes
        would otherwise be parsed as the next request on the connection.
        """
        if self.request_version == "HTTP/0.9":
            # No body framing exists, so never reuse the connection.
            self.close_connection = True
            return b""

        # Neither signal covers the other. The parser can drop a header and
        # report only a defect, or stop early and leave only a payload.
        malformed = bool(self.headers.defects or self.headers.get_payload())
        lengths = self.headers.get_all("Content-Length", ["0"])
        declared = lengths[0].strip(" \t")
        if (
            malformed
            or "Transfer-Encoding" in self.headers
            or len(lengths) != 1
            # int() alone also accepts signs, underscores and non-ASCII digits.
            or not (declared.isascii() and declared.isdigit())
        ):
            self._refuse_body(400, "framing", "Request framing is malformed or unsupported.")
            return None

        try:
            length = int(declared)
        except ValueError:  # Valid digits beyond Python's integer digit limit.
            length = MAX_REQUEST_BYTES + 1
        if length > MAX_REQUEST_BYTES:
            self._refuse_body(
                413, "size", f"Request body must be at most {MAX_REQUEST_BYTES} bytes."
            )
            return None

        body = self.rfile.read(length)
        if len(body) != length:
            self._refuse_body(400, "framing", "Request body ended before its declared length.")
            return None
        return body

    def do_OPTIONS(self) -> None:
        if self._read_body() is None:
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def do_GET(self) -> None:
        if self._read_body() is None:
            return
        self._respond(
            405,
            {
                "service_version": SERVICE_VERSION,
                "error": "method",
                "reasons": [f"Use POST {VALIDATE_PATH}."],
                "authorization": AUTHORIZATION_STATUS,
                "execution": EXECUTION_STATUS,
            },
        )

    def do_POST(self) -> None:
        raw = self._read_body()
        if raw is None:
            return

        if self.path != VALIDATE_PATH:
            self._respond(
                404,
                {
                    "service_version": SERVICE_VERSION,
                    "error": "route",
                    "reasons": [f"Unknown route. The only route is POST {VALIDATE_PATH}."],
                    "authorization": AUTHORIZATION_STATUS,
                    "execution": EXECUTION_STATUS,
                },
            )
            return

        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            # ValueError covers invalid UTF-8, JSON syntax and integer conversion limits.
            self._respond(
                400,
                {
                    "service_version": SERVICE_VERSION,
                    "error": "json",
                    "reasons": ["Request body could not be decoded as JSON."],
                    "authorization": AUTHORIZATION_STATUS,
                    "execution": EXECUTION_STATUS,
                },
            )
            return

        status, body = validate_mission_payload(payload)
        self._respond(status, body)

    def log_message(self, format: str, *args: Any) -> None:
        # Deliberately quiet: mission proposals carry operator-selected
        # coordinates and must not land in a terminal scrollback by default.
        return


class ValidationServer(ThreadingHTTPServer):
    """Refuse connections above the cap before creating a worker thread."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def process_request(self, request: Any, client_address: Any) -> None:
        # Runs on the accept loop, so refuse without waiting or responding.
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            # The worker never started, so it cannot release the slot.
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def serve(port: int = DEFAULT_PORT) -> None:
    """Run the Phase 0 service on IPv4 loopback only.

    The bind host is intentionally not a parameter. Changing network exposure
    requires a code change and review rather than a command-line or API option.
    """

    httpd = ValidationServer((LOOPBACK_HOST, port), ValidationRequestHandler)
    actual_port = int(httpd.server_address[1])
    print(
        "Nightjar validation service (read-only) on "
        f"http://{LOOPBACK_HOST}:{actual_port}{VALIDATE_PATH}"
    )
    print("This service cannot authorize or execute anything.")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    serve()
