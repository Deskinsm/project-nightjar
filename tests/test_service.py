import ast
import http.client
import inspect
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from nightjar import service
from nightjar.policy import PolicyLimits
from nightjar.service import (
    AUTHORIZATION_STATUS,
    EXECUTION_STATUS,
    LOOPBACK_HOST,
    MAX_REQUEST_BYTES,
    VALIDATE_PATH,
    ValidationRequestHandler,
    validate_mission_payload,
)

MISSION_ID = "42b6a3fd-1b5c-4d2a-9c86-b82679b2f88c"

SAFE_MISSION = {
    "mission_id": MISSION_ID,
    "description": "ATAK phase 0 validation probe.",
    "actions": [
        {"type": "takeoff", "altitude_m": 5},
        {"type": "goto", "north_m": 10, "east_m": 10, "altitude_m": 5},
        {"type": "return_home"},
        {"type": "land"},
    ],
}

UNSAFE_MISSION = {
    "mission_id": MISSION_ID,
    "description": "Beyond the policy fence.",
    "actions": [
        {"type": "takeoff", "altitude_m": 500},
        {"type": "goto", "north_m": 1000, "east_m": 1000, "altitude_m": 500},
        {"type": "land"},
    ],
}


# --- Structural guarantees ------------------------------------------------


def _import_targets(source: str) -> set[str]:
    """Normalize imports, including ``from . import approval`` forms."""

    tree = ast.parse(source)
    imported: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
            continue

        if not isinstance(node, ast.ImportFrom):
            continue

        if node.level:
            # service.py is directly inside the nightjar package. Imports above
            # that package are never needed by this Phase 0 boundary.
            if node.level != 1:
                imported.add(f"<relative-level-{node.level}>")
                continue

            if node.module:
                imported.add(f"nightjar.{node.module}")
            else:
                imported.update(f"nightjar.{alias.name}" for alias in node.names)
            continue

        module = node.module or ""
        if module == "nightjar":
            imported.update(f"nightjar.{alias.name}" for alias in node.names)
        elif module:
            imported.add(module)

    return imported


def test_service_module_imports_only_read_only_nightjar_dependencies() -> None:
    """Relative or absolute imports cannot quietly reach approval or execution."""

    source = Path("src/nightjar/service.py").read_text(encoding="utf-8")
    imported = _import_targets(source)

    nightjar_imports = {name for name in imported if name.startswith("nightjar.")}
    allowed_nightjar_imports = {
        "nightjar.models",
        "nightjar.policy",
        "nightjar.security",
    }

    assert nightjar_imports <= allowed_nightjar_imports
    assert not any(name == "mavsdk" or name.startswith("mavsdk.") for name in imported)
    assert not any(name.startswith("<relative-level-") for name in imported)


def test_serve_has_no_configurable_host_and_binds_loopback(monkeypatch) -> None:
    """Network exposure requires a code change, not a caller-supplied host."""

    assert tuple(inspect.signature(service.serve).parameters) == ("port",)
    assert LOOPBACK_HOST == "127.0.0.1"

    captured: dict[str, object] = {}

    class FakeServer:
        server_address = (LOOPBACK_HOST, 8787)

        def __init__(self, address, handler) -> None:
            captured["address"] = address
            captured["handler"] = handler

        def serve_forever(self) -> None:
            raise KeyboardInterrupt

        def server_close(self) -> None:
            captured["closed"] = True

    monkeypatch.setattr(service, "ValidationServer", FakeServer)
    service.serve(port=8787)

    assert captured["address"] == (LOOPBACK_HOST, 8787)
    assert captured["handler"] is ValidationRequestHandler
    assert captured["closed"] is True


def test_authorization_and_execution_are_never_granted() -> None:
    for payload in ({"mission": SAFE_MISSION}, {"mission": UNSAFE_MISSION}, {}, {"mission": {}}):
        _, body = validate_mission_payload(payload)
        assert body["authorization"] == AUTHORIZATION_STATUS == "REQUIRED_NOT_GRANTED"
        assert body["execution"] == EXECUTION_STATUS == "NOT_AVAILABLE_IN_THIS_SERVICE"


# --- Contract -------------------------------------------------------------


def test_safe_mission_is_approved_with_full_contract() -> None:
    status, body = validate_mission_payload({"mission": SAFE_MISSION})

    assert status == 200
    assert body["approved"] is True
    assert body["reasons"] == []
    assert len(body["mission_sha256"]) == 64
    assert len(body["policy_sha256"]) == 64
    assert body["policy_limits"]["max_altitude_m"] == PolicyLimits().max_altitude_m
    assert body["normalized_mission"]["mission_id"] == MISSION_ID
    assert len(body["normalized_mission"]["actions"]) == 4


def test_unsafe_mission_is_rejected_with_reasons() -> None:
    status, body = validate_mission_payload({"mission": UNSAFE_MISSION})

    assert status == 200
    assert body["approved"] is False
    assert body["reasons"]
    assert any("altitude" in reason for reason in body["reasons"])


def test_hash_is_stable_across_calls_when_mission_id_is_supplied() -> None:
    first = validate_mission_payload({"mission": SAFE_MISSION})[1]["mission_sha256"]
    second = validate_mission_payload({"mission": SAFE_MISSION})[1]["mission_sha256"]

    assert first == second


def test_hash_changes_when_mission_id_is_omitted() -> None:
    """Documents the uuid4 default_factory gotcha the client must avoid."""

    without_id = {key: value for key, value in SAFE_MISSION.items() if key != "mission_id"}

    first = validate_mission_payload({"mission": without_id})[1]["mission_sha256"]
    second = validate_mission_payload({"mission": without_id})[1]["mission_sha256"]

    assert first != second


def test_missing_mission_key_is_rejected() -> None:
    status, body = validate_mission_payload({"actions": []})

    assert status == 422
    assert body["error"] == "schema"


def test_unknown_field_is_rejected() -> None:
    status, body = validate_mission_payload(
        {"mission": {**SAFE_MISSION, "override_policy": True}},
    )

    assert status == 422
    assert body["error"] == "schema"


def test_custom_limits_change_the_policy_hash() -> None:
    default_body = validate_mission_payload({"mission": SAFE_MISSION})[1]
    strict_body = validate_mission_payload(
        {"mission": SAFE_MISSION},
        limits=PolicyLimits(max_altitude_m=3.0),
    )[1]

    assert default_body["policy_sha256"] != strict_body["policy_sha256"]
    assert strict_body["approved"] is False


# --- HTTP layer -----------------------------------------------------------


@pytest.fixture
def live_service():
    httpd = service.ValidationServer((LOOPBACK_HOST, 0), ValidationRequestHandler)
    # A short poll keeps shutdown from dominating the framing matrix.
    thread = threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True)
    thread.start()

    yield f"http://{LOOPBACK_HOST}:{httpd.server_address[1]}"

    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def _request(base_url: str, path: str, payload: dict) -> urllib.request.Request:
    return urllib.request.Request(
        base_url + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )


def _post(base_url: str, path: str, payload: dict) -> tuple[int, dict]:
    request = _request(base_url, path, payload)

    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_http_validate_round_trip(live_service: str) -> None:
    status, body = _post(live_service, VALIDATE_PATH, {"mission": SAFE_MISSION})

    assert status == 200
    assert body["approved"] is True
    assert body["authorization"] == "REQUIRED_NOT_GRANTED"


def test_http_responses_are_not_cacheable(live_service: str) -> None:
    request = _request(live_service, VALIDATE_PATH, {"mission": SAFE_MISSION})

    with urllib.request.urlopen(request, timeout=5) as response:
        assert response.headers["Cache-Control"] == "no-store"


def test_http_unknown_route_is_rejected(live_service: str) -> None:
    status, body = _post(live_service, "/v1/missions/execute", {"mission": SAFE_MISSION})

    assert status == 404
    assert body["error"] == "route"


def test_http_get_is_rejected(live_service: str) -> None:
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(live_service + VALIDATE_PATH, timeout=5)

    assert exc_info.value.code == 405
    assert exc_info.value.headers["Cache-Control"] == "no-store"


def test_http_malformed_json_is_rejected(live_service: str) -> None:
    request = urllib.request.Request(
        live_service + VALIDATE_PATH,
        data=b"{not json",
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(request, timeout=5)

    assert exc_info.value.code == 400


def test_http_oversized_body_is_rejected(live_service: str) -> None:
    parsed = urllib.parse.urlsplit(live_service)

    assert parsed.hostname is not None
    assert parsed.port is not None

    connection = http.client.HTTPConnection(
        parsed.hostname,
        parsed.port,
        timeout=5,
    )

    try:
        connection.putrequest("POST", VALIDATE_PATH)
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", str(MAX_REQUEST_BYTES + 1))
        connection.endheaders()

        response = connection.getresponse()
        body = json.loads(response.read())

        assert response.status == 413
        assert body["error"] == "size"
        assert response.getheader("Connection") == "close"
    finally:
        connection.close()


@pytest.mark.parametrize(
    "raw",
    [b"[" * 60_000, b'{"mission":' + b"9" * 5_000 + b"}", b"\xff"],
    ids=["nesting", "integer", "utf8"],
)
def test_http_decoder_limits_preserve_connection(live_service: str, raw: bytes) -> None:
    connection = http.client.HTTPConnection(urllib.parse.urlsplit(live_service).netloc, timeout=5)
    try:
        connection.request("POST", VALIDATE_PATH, raw)
        original = connection.sock
        response = connection.getresponse()
        body = json.loads(response.read())
        # With a relaxed Python digit limit the integer reaches schema validation.
        limit = getattr(sys, "get_int_max_str_digits", lambda: 0)()
        if raw.startswith(b'{"mission":') and (limit == 0 or limit >= 5_000):
            assert response.status == 422
            assert body["error"] == "schema"
        else:
            assert response.status == 400
            assert body["error"] == "json"
            assert body["reasons"] == ["Request body could not be decoded as JSON."]
        assert body["authorization"] == AUTHORIZATION_STATUS
        assert body["execution"] == EXECUTION_STATUS
        assert "approved" not in body

        connection.request("POST", VALIDATE_PATH, json.dumps({"mission": SAFE_MISSION}))
        assert connection.sock is original
        follow_up = connection.getresponse()
        assert follow_up.status == 200
        assert json.loads(follow_up.read())["approved"] is True
    finally:
        connection.close()


def test_http_extreme_holds_are_schema_errors(live_service, huge_holds):
    status, body = _post(live_service, VALIDATE_PATH, {"mission": huge_holds})
    assert status == 422 and body["error"] == "schema"
    assert body["authorization"] == AUTHORIZATION_STATUS
    assert body["execution"] == EXECUTION_STATUS


@pytest.mark.parametrize(
    "duration, status, approved",
    [
        (0, 422, None),
        (1, 200, True),
        (60, 200, True),
        (61, 200, False),
        (86_400, 200, False),
        (86_401, 422, None),
    ],
)
def test_hold_duration_schema_and_policy_boundaries(duration, status, approved):
    mission = {
        "description": "Single hold",
        "actions": [
            {"type": "takeoff", "altitude_m": 5},
            {"type": "hold", "duration_seconds": duration},
            {"type": "land"},
        ],
    }
    actual, body = validate_mission_payload({"mission": mission})
    assert actual == status
    if status == 422:
        assert body["error"] == "schema"
    else:
        assert body["approved"] is approved
        if not approved:
            assert any("duration" in reason for reason in body["reasons"])


# --- Request framing ------------------------------------------------------

VALID_BODY = json.dumps({"mission": SAFE_MISSION}).encode()
# Answered with its own 405 if any body bytes are ever parsed as a request.
SMUGGLED = b"GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"


def _raw(method: str, path: str, headers: list[str], body: bytes = b"") -> bytes:
    head = "\r\n".join([f"{method} {path} HTTP/1.1", "Host: x", *headers, "", ""])
    return head.encode("iso-8859-1") + body


def _sized(method: str, path: str, body: bytes, *headers: str) -> bytes:
    return _raw(method, path, [f"Content-Length: {len(body)}", *headers], body)


def _exchange(base_url: str, sent: bytes, *, half_close: bool = False) -> list[tuple]:
    """Send raw bytes on one connection. Return each (status, close header, body) until EOF."""
    parsed = urllib.parse.urlsplit(base_url)
    responses = []
    with socket.create_connection((parsed.hostname, parsed.port), timeout=5) as client:
        client.sendall(sent)
        if half_close:
            client.shutdown(socket.SHUT_WR)
        with client.makefile("rb") as stream:
            while line := stream.readline():
                status = int(line.split()[1])
                headers = http.client.parse_headers(stream)
                if status == 204:
                    # A 204 has no body and must not declare a length.
                    assert "Content-Length" not in headers
                    assert "Transfer-Encoding" not in headers
                    body = b""
                else:
                    body = stream.read(int(headers["Content-Length"]))
                responses.append((status, headers["Connection"], body))
    return responses


FOLLOW_UP = _sized("POST", VALIDATE_PATH, VALID_BODY, "Connection: close")


@pytest.mark.parametrize(
    "method, path, status",
    [
        ("POST", "/v1/missions/execute", 404),
        ("GET", VALIDATE_PATH, 405),
        ("OPTIONS", VALIDATE_PATH, 204),
    ],
)
@pytest.mark.parametrize("body", [b"", SMUGGLED, b"x" * MAX_REQUEST_BYTES], ids=len)
def test_framed_body_is_consumed_and_connection_reused(
    live_service: str, method: str, path: str, status: int, body: bytes
) -> None:
    first, second = _exchange(live_service, _sized(method, path, body) + FOLLOW_UP)

    assert first[:2] == (status, None)
    assert second[:2] == (200, "close")
    assert json.loads(second[2])["approved"] is True


HANDLERS = [
    ("POST", VALIDATE_PATH),
    ("POST", "/v1/missions/execute"),
    ("GET", VALIDATE_PATH),
    ("OPTIONS", VALIDATE_PATH),
]

REFUSED_FRAMING = {
    "chunked": (["Transfer-Encoding: chunked"], 400),
    "chunked-and-length": (["Transfer-Encoding: chunked", "Content-Length: 2"], 400),
    "conflicting-lengths": (["Content-Length: 2", f"Content-Length: {len(SMUGGLED) + 2}"], 400),
    "repeated-length": (["Content-Length: 2", "Content-Length: 2"], 400),
    # The parser leaves a payload and a defect, only a payload, or only a defect.
    "malformed-header": (["Not a header", "Content-Length: 2"], 400),
    "space-before-colon": (["Content-Length : 2"], 400),
    "stray-carriage-return": (["X: a\r", "Content-Length: 2"], 400),
    "empty-header-name": ([": x", "Content-Length: 2"], 400),
    "multipart-without-boundary": (["Content-Type: multipart/x", "Content-Length: 2"], 400),
    "negative": (["Content-Length: -1"], 400),
    "signed": (["Content-Length: +2"], 400),
    "underscore": (["Content-Length: 0_2"], 400),
    "non-ascii-digit": (["Content-Length: \xb2"], 400),
    "empty": (["Content-Length: "], 400),
    "word": (["Content-Length: two"], 400),
    "list": (["Content-Length: 2, 2"], 400),
    "oversized": ([f"Content-Length: {MAX_REQUEST_BYTES + 1}"], 413),
    "digit-limit": (["Content-Length: " + "9" * 5_000], 413),
}


def _assert_refused(response: tuple, status: int) -> None:
    actual, connection, raw = response
    body = json.loads(raw)
    assert (actual, connection) == (status, "close")
    assert body["error"] == {400: "framing", 413: "size"}[status]
    assert body["authorization"] == AUTHORIZATION_STATUS
    assert body["execution"] == EXECUTION_STATUS
    assert "approved" not in body


@pytest.mark.parametrize("headers, status", REFUSED_FRAMING.values(), ids=REFUSED_FRAMING)
@pytest.mark.parametrize("method, path", HANDLERS)
def test_refused_framing_precedes_every_handler(
    live_service: str, method: str, path: str, headers: list[str], status: int
) -> None:
    request = _raw(method, path, headers, b"{}" + SMUGGLED)
    (response,) = _exchange(live_service, request + FOLLOW_UP)
    _assert_refused(response, status)


@pytest.mark.parametrize("method, path", HANDLERS)
def test_folded_first_header_is_refused(live_service: str, method: str, path: str) -> None:
    request = _sized(method, path, b"{}").replace(b"Host: x", b" folded", 1)
    (response,) = _exchange(live_service, request + FOLLOW_UP)
    _assert_refused(response, 400)


@pytest.mark.parametrize("method, path", HANDLERS)
def test_truncated_body_is_refused(live_service: str, method: str, path: str) -> None:
    """A complete mission inside an incomplete body must not receive a verdict."""
    request = _raw(method, path, ["Content-Length: 5000"], VALID_BODY)
    (response,) = _exchange(live_service, request, half_close=True)
    _assert_refused(response, 400)


def test_client_requested_close_is_preserved(live_service: str) -> None:
    ((status, connection, _),) = _exchange(live_service, FOLLOW_UP + FOLLOW_UP)
    assert (status, connection) == (200, "close")


def test_legacy_version_cannot_keep_the_connection(live_service: str) -> None:
    request = _sized("POST", "/unknown", SMUGGLED, "Connection: keep-alive")
    request = request.replace(b"HTTP/1.1", b"HTTP/0.9", 1)
    parsed = urllib.parse.urlsplit(live_service)
    with socket.create_connection((parsed.hostname, parsed.port), timeout=5) as client:
        client.sendall(request)
        with client.makefile("rb") as stream:
            received = stream.read()

    # HTTP/0.9 responses have no status line. Exactly one JSON document arrives.
    assert json.loads(received)["error"] == "route"


def test_unsupported_method_closes_the_connection(live_service: str) -> None:
    ((status, connection, _),) = _exchange(live_service, _sized("PUT", "/x", SMUGGLED) + FOLLOW_UP)
    assert (status, connection) == (501, "close")


# --- Resource limits ------------------------------------------------------

STALLS = {
    "silent": b"",
    "request-line": b"POST /v1/miss",
    "headers": b"POST /unknown HTTP/1.1\r\nHost: x\r\nContent-Le",
    "body": _raw("POST", VALIDATE_PATH, ["Content-Length: 100"], b"{"),
}


def _connect(base_url: str) -> socket.socket:
    parsed = urllib.parse.urlsplit(base_url)
    return socket.create_connection((parsed.hostname, parsed.port), timeout=5)


def _closed_without_response(client: socket.socket) -> bool:
    try:
        return client.recv(1) == b""
    except ConnectionError:  # Closing with unread bytes can reset the connection.
        return True


def _round_trip(client: socket.socket) -> bool:
    """Complete one request and leave the connection open. False if it was refused."""
    try:
        client.sendall(_sized("POST", VALIDATE_PATH, VALID_BODY))
        response = http.client.HTTPResponse(client)
        response.begin()
        return response.status == 200 and json.loads(response.read())["approved"] is True
    except (ConnectionError, http.client.BadStatusLine):
        return False


def _hold_connections(base_url: str, count: int) -> list[socket.socket]:
    """Open connections that each occupy a worker. Wait for earlier workers to finish."""
    held = []
    give_up = time.monotonic() + 5
    while len(held) < count:
        client = _connect(base_url)
        if _round_trip(client):
            held.append(client)
            continue
        client.close()
        assert time.monotonic() < give_up, f"only {len(held)} of {count} slots available"
        time.sleep(0.01)
    return held


def test_approved_resource_limits() -> None:
    assert service.REQUEST_DEADLINE_SECONDS == 10
    assert service.MAX_CONNECTIONS == 16
    assert MAX_REQUEST_BYTES == 64 * 1024


@pytest.mark.parametrize("reused", [False, True], ids=["first", "keep-alive"])
@pytest.mark.parametrize("partial", STALLS.values(), ids=STALLS)
def test_stalled_request_is_closed(monkeypatch, live_service, partial: bytes, reused: bool) -> None:
    monkeypatch.setattr(service, "REQUEST_DEADLINE_SECONDS", 0.4)
    with _connect(live_service) as client:
        if reused:
            assert _round_trip(client)
        started = time.monotonic()
        client.sendall(partial)
        assert _closed_without_response(client)
        assert 0.2 < time.monotonic() - started < 3


@pytest.mark.parametrize(
    "opening",
    [
        b"GET /",
        b"GET / HTTP/1.1\r\nX: ",
        _raw("POST", VALIDATE_PATH, [f"Content-Length: {MAX_REQUEST_BYTES}"]),
    ],
    ids=["request-line", "headers", "body"],
)
def test_partial_progress_does_not_extend_the_deadline(
    monkeypatch, live_service: str, opening: bytes
) -> None:
    monkeypatch.setattr(service, "REQUEST_DEADLINE_SECONDS", 0.6)
    with _connect(live_service) as client:
        client.settimeout(0.05)  # Paces one byte per wait, far inside the deadline.
        started = time.monotonic()
        client.sendall(opening)
        while time.monotonic() - started < 5:
            try:
                client.sendall(b"x")
                assert client.recv(1) == b""
                break
            except TimeoutError:
                continue
            except ConnectionError:
                break
        assert 0.4 < time.monotonic() - started < 4


def test_each_request_gets_a_new_deadline(monkeypatch, live_service: str) -> None:
    monkeypatch.setattr(service, "REQUEST_DEADLINE_SECONDS", 1.5)
    with _connect(live_service) as client:
        started = time.monotonic()
        for _ in range(4):
            assert _round_trip(client)
            time.sleep(0.5)
        assert time.monotonic() - started > 1.5
        assert _round_trip(client)


def test_unread_response_is_bounded(monkeypatch) -> None:
    monkeypatch.setattr(service, "REQUEST_DEADLINE_SECONDS", 0.2)
    server, client = socket.socketpair()
    with server, client:
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            service._DeadlineSocket(server).write(b"x" * 50_000_000)
        assert 0.2 < time.monotonic() - started < 3


def test_connection_cap_refuses_before_creating_a_worker(monkeypatch, live_service: str) -> None:
    workers = []
    original = service.ValidationServer.process_request_thread

    def record(self, request, client_address):
        workers.append(client_address)
        original(self, request, client_address)

    monkeypatch.setattr(service.ValidationServer, "process_request_thread", record)
    held = _hold_connections(live_service, service.MAX_CONNECTIONS)
    try:
        for _ in range(3):
            with _connect(live_service) as extra:
                assert _closed_without_response(extra)
        assert len(workers) == service.MAX_CONNECTIONS
        # Connections already admitted keep working at the cap.
        assert all(_round_trip(client) for client in held)

        held.pop().close()
        held += _hold_connections(live_service, 1)
    finally:
        for client in held:
            client.close()


@pytest.mark.parametrize("ending", ["completed", "disconnected", "timeout", "exception", "thread"])
def test_capacity_recovers_after_every_ending(monkeypatch, ending: str) -> None:
    monkeypatch.setattr(service, "MAX_CONNECTIONS", 2)
    httpd = service.ValidationServer((LOOPBACK_HOST, 0), ValidationRequestHandler)
    accept = threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True)
    accept.start()
    url = f"http://{LOOPBACK_HOST}:{httpd.server_address[1]}"

    def fail(*args, **kwargs):
        raise RuntimeError("unexpected")

    # Each round fills every slot, so one leaked slot fails the next round.
    held = []
    try:
        for _ in range(3):
            if ending == "thread":
                with monkeypatch.context() as patch:
                    patch.setattr(threading.Thread, "start", fail)
                    for _ in range(3):
                        with _connect(url) as client:
                            assert _closed_without_response(client)
                continue

            with monkeypatch.context() as patch:
                if ending == "timeout":
                    patch.setattr(service, "REQUEST_DEADLINE_SECONDS", 0.2)
                held = _hold_connections(url, 2)
                if ending == "exception":
                    patch.setattr(service, "validate_mission_payload", fail)
                for client in held:
                    if ending == "completed":
                        client.sendall(FOLLOW_UP)
                        assert client.recv(12) == b"HTTP/1.1 200"
                    elif ending == "disconnected":
                        client.sendall(STALLS["body"])
                    else:
                        client.sendall(STALLS["body"] if ending == "timeout" else FOLLOW_UP)
                        assert _closed_without_response(client)
                    client.close()
        held = _hold_connections(url, 2)
    finally:
        for client in held:
            client.close()
        httpd.shutdown()
        httpd.server_close()
        accept.join(timeout=5)
