import base64
import json
import os
import sqlite3
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nightjar import cli
from nightjar import supervised_run as runtime
from nightjar.approval import build_approval_payload
from nightjar.audit_chain import verify_audit
from nightjar.home import snapshot_from_telemetry
from nightjar.key_registry import OfflineRegistry, fingerprint
from nightjar.policy import PolicyLimits
from nightjar.security import canonical_json_bytes

MISSION = Path("missions/example_mission.json")
HOME = snapshot_from_telemetry(latitude_deg=45, longitude_deg=-122, absolute_altitude_m=3)


def signed(ctx, **updates):
    payload = build_approval_payload(
        mission=ctx.mission, limits=PolicyLimits(), executor="dry-run", home=HOME, ttl_seconds=120
    ).model_dump()
    payload.update(
        approval_version="nightjar-approval-v2",
        installation_id=str(ctx.pin.installation_id),
        key_id=ctx.pin.key_id,
    )
    payload.update(updates)
    signature = ctx.key.sign(canonical_json_bytes(payload))
    return canonical_json_bytes(
        {"payload": payload, "signature_b64": base64.b64encode(signature).decode()}
    )


def reopen(ctx):
    ctx.session = ctx.host.publish_stop(ctx.host.stop())
    ctx.registry.enable(ctx.pin)
    assert ctx.host.enable(ctx.session, ctx.pin)


@pytest.fixture
def ctx(tmp_path, monkeypatch, ledger):
    if os.name != "posix":
        pytest.skip("POSIX registry")
    tmp_path = tmp_path.resolve()
    admin, state = tmp_path / "admin", tmp_path / "state"
    for p in (admin, state):
        p.mkdir(mode=0o700)
    registry = OfflineRegistry(admin, state / "registry.db")
    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    pin = registry.provision(pub, purpose="dry-run", confirmed=fingerprint(pub), operator="test")
    host = runtime.DryRunHost(registry)
    mission = cli.load_mission(MISSION)
    ctx = SimpleNamespace(
        registry=registry,
        key=key,
        pin=pin,
        host=host,
        mission=mission,
        ledger=ledger,
        log=ledger.parent / f"{mission.mission_id}.jsonl",
        approval=tmp_path / "approval.json",
    )
    reopen(ctx)
    ctx.data = signed(ctx)
    ctx.approval.write_bytes(ctx.data)
    monkeypatch.setattr(runtime, "_endpoint", lambda: tmp_path / "host.sock")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "nightjar",
            "run",
            str(MISSION),
            "--executor",
            "dry-run",
            "--approval-file",
            str(ctx.approval),
        ],
    )
    return ctx


def rows(ctx):
    with closing(sqlite3.connect(ctx.registry.database)) as db:
        return db.execute("SELECT nonce,key_id FROM consumed_approvals").fetchall()


def run_cli(ctx):
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            runtime, "submit", lambda proposal, data: ctx.host.run(ctx.session, proposal, data)
        )
        return cli.main()


def test_socket_round_trip(ctx):
    with runtime.listener(ctx.host, ctx.session) as serve, ThreadPoolExecutor(1) as pool:
        result = pool.submit(serve)
        code = cli.main()
        result.result(timeout=8)
        assert code == 0
    assert ctx.host.handoffs == 1 and len(rows(ctx)) == 1
    assert not runtime._endpoint().exists()


def test_lost_response(ctx, monkeypatch):
    def lost(proposal, data):
        assert ctx.host.run(ctx.session, proposal, data) == 0
        raise runtime.UncertainResult

    monkeypatch.setattr(runtime, "submit", lost)
    assert cli.main() == 5
    assert ctx.log.exists() and not ctx.ledger.exists()
    assert run_cli(ctx) == 4 and reason(ctx) == "approval_replay"


def test_synthetic_verdict_forbidden(ctx):
    with pytest.raises(RuntimeError):
        ctx.host.finish_check(b"test", passed=True)
    assert ctx.host.handoffs == 0


def reason(ctx):
    return json.loads(ctx.ledger.read_text().splitlines()[-1])["details"]["reason_code"]


def test_cli_signature_and_replay(ctx, capsys):
    assert run_cli(ctx) == 0
    assert "verified and consumed" in capsys.readouterr().out
    assert not ctx.ledger.exists()
    record = json.loads(ctx.log.read_text().splitlines()[0])
    assert record["event"] == "mission_started"
    assert record["details"]["installation_purpose"] == ctx.pin.purpose
    assert record["details"]["key_id"] == ctx.pin.key_id
    assert record["details"]["installation_id"] == str(ctx.pin.installation_id)
    assert run_cli(ctx) == 4
    assert reason(ctx) == "approval_replay"
    assert ctx.host.handoffs == 1
    nonce = json.loads(ctx.data)["payload"]["nonce"]
    assert rows(ctx) == [(nonce, ctx.pin.key_id)]
    for path in (ctx.log, ctx.ledger):
        assert nonce not in path.read_text()
        with path.open("rb") as stream:
            verify_audit(stream)


@pytest.mark.parametrize(
    "flag", ["--nonce-db", "--public-key-file", "--registry", "--socket", "--test-mode"]
)
def test_normal_run_cannot_override_trust(flag):
    with pytest.raises(SystemExit) as error:
        cli.build_parser().parse_args(
            [
                "run",
                "mission",
                "--executor",
                "dry-run",
                "--approval-file",
                "approval",
                flag,
                "injected",
            ]
        )
    assert error.value.code == 2


def test_missing_host_and_disabled_adapter(ctx):
    assert cli.main() == 4
    assert reason(ctx) == "admission_closed"
    sys.argv[4] = "mavsdk"
    assert cli.main() == 4
    assert reason(ctx) == "executor_disabled"
    assert not rows(ctx) and not ctx.log.exists()


def test_fixed_endpoint_ignores_environment(monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX endpoint")
    import pwd

    for name in ("HOME", "XDG_STATE_HOME", "NIGHTJAR_SOCKET", "USER"):
        monkeypatch.setenv(name, "/tmp/ignored")
    assert (
        runtime._endpoint()
        == Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".nightjar" / "dry-run.sock"
    )


def test_invalid_signature_and_load_errors(ctx):
    ctx.approval.unlink()
    assert cli.main() == 3
    assert reason(ctx) == "authorization_load_error"
    trusted = ctx.key
    ctx.key = Ed25519PrivateKey.generate()
    ctx.approval.write_bytes(signed(ctx))
    assert run_cli(ctx) == 4 and reason(ctx) == "approval_invalid"
    assert ctx.pin.key_id not in ctx.ledger.read_text()
    assert not ctx.log.exists() and not rows(ctx)
    ctx.key = trusted
    ctx.approval.write_bytes(ctx.data)
    assert run_cli(ctx) == 0


@pytest.mark.parametrize(
    "field", ["legacy", "duplicate", "executor", "mission", "policy", "expired"]
)
def test_binding_refusals(ctx, field):
    data = ctx.data
    if field == "legacy":
        value = json.loads(data)
        for k in ("approval_version", "installation_id", "key_id"):
            del value["payload"][k]
        data = canonical_json_bytes(value)
    elif field == "duplicate":
        data = data.replace(b'"executor":', b'"executor":"dry-run","executor":')
    elif field == "executor":
        data = signed(ctx, executor="mavsdk-sim")
    elif field == "expired":
        data = signed(
            ctx, issued_at_unix=int(time.time()) - 120, expires_at_unix=int(time.time()) - 1
        )
    else:
        data = signed(ctx, **{field + "_sha256": "0" * 64})
    assert ctx.host.run(ctx.session, MISSION.read_bytes(), data) == 4
    assert not rows(ctx) and not ctx.log.exists()


def test_replay_across_rotation(ctx):
    assert run_cli(ctx) == 0
    nonce = rows(ctx)[0][0]
    old = ctx.session
    ctx.host.publish_stop(ctx.host.stop())
    ctx.key = Ed25519PrivateKey.generate()
    pub = ctx.key.public_key()
    ctx.pin = ctx.registry.rotate(ctx.pin, pub, confirmed=fingerprint(pub), operator="test")
    reopen(ctx)
    assert ctx.host.run(old, MISSION.read_bytes(), signed(ctx)) == 4
    assert run_cli(ctx) == 4
    ctx.approval.write_bytes(signed(ctx, nonce=nonce))
    assert run_cli(ctx) == 4 and reason(ctx) == "approval_replay"
    ctx.approval.write_bytes(signed(ctx))
    assert run_cli(ctx) == 0 and len(rows(ctx)) == 2


@pytest.mark.parametrize("change", ["stop", "revoke", "reenable", "row", "expiry"])
def test_after_commit_before_admission(ctx, monkeypatch, change):
    original = runtime.reserve_approval

    def intercept(**kwargs):
        payload = original(**kwargs)
        if change == "stop":
            assert ctx.host.stop().closed
        elif change == "revoke":
            ctx.registry.revoke(ctx.pin, operator="test")
        elif change == "reenable":
            ctx.registry.stop()
            ctx.registry.enable(ctx.pin)
        elif change == "expiry":
            monkeypatch.setattr(runtime.time, "time", lambda: payload.expires_at_unix)
        else:
            with closing(sqlite3.connect(ctx.registry.database, isolation_level=None)) as db:
                db.execute("UPDATE consumed_approvals SET executor='mavsdk'")
        return payload

    monkeypatch.setattr(runtime, "reserve_approval", intercept)
    assert ctx.host.run(ctx.session, MISSION.read_bytes(), ctx.data) == 4
    assert len(rows(ctx)) == 1 and not ctx.log.exists() and ctx.host.handoffs == 0


def test_old_request_cannot_spend_after_reenable(ctx, monkeypatch):
    original = runtime.reserve_approval

    def change(**kwargs):
        ctx.registry.stop()
        ctx.registry.enable(ctx.pin)
        return original(**kwargs)

    monkeypatch.setattr(runtime, "reserve_approval", change)
    assert run_cli(ctx) == 4 and not rows(ctx)


def test_late_result_and_parallel_stop(ctx, monkeypatch):
    entered, release = Event(), Event()
    original = runtime.reserve_approval

    def wait(**kwargs):
        payload = original(**kwargs)
        entered.set()
        assert release.wait(6)
        return payload

    with ThreadPoolExecutor(1) as pool:
        with monkeypatch.context() as patch:
            patch.setattr(runtime, "reserve_approval", wait)
            future = pool.submit(ctx.host.run, ctx.session, MISSION.read_bytes(), ctx.data)
            try:
                assert entered.wait(5)
                start = time.monotonic()
                assert ctx.host.stop().closed and time.monotonic() - start < 2
                reopen(ctx)
            finally:
                release.set()
        assert future.result() == 4
    assert ctx.host.handoffs == 0 and len(rows(ctx)) == 1
    assert run_cli(ctx) == 4 and reason(ctx) == "approval_replay"


def test_failed_audit_does_not_refund(ctx, monkeypatch):
    def fail(**kwargs):
        raise OSError

    monkeypatch.setattr("nightjar.executor.write_audit_record", fail)
    assert run_cli(ctx) == 5
    assert not ctx.log.exists()
    assert run_cli(ctx) == 4 and reason(ctx) == "approval_replay"


def test_store_failure(ctx, monkeypatch):
    def fail(**kwargs):
        raise sqlite3.OperationalError("private-value")

    monkeypatch.setattr(runtime, "reserve_approval", fail)
    assert run_cli(ctx) == 4 and reason(ctx) == "nonce_store_error"
    assert "private-value" not in ctx.ledger.read_text()
    assert not rows(ctx)


@pytest.mark.parametrize("proposal", [b"{}", b'{"mission_id":1,"mission_id":2}', b" " * 65537])
def test_host_rejects_malformed_proposals(ctx, proposal):
    assert ctx.host.run(ctx.session, proposal, ctx.data) == 2
    assert reason(ctx) == "mission_load_error"
    assert not rows(ctx) and not ctx.log.exists()


def test_direct_host_policy_refusal(ctx):
    denied = Path("missions/rejected_mission.json").read_bytes()
    assert ctx.host.run(ctx.session, denied, ctx.data) == 1
    assert reason(ctx) == "policy_violation"
    assert not rows(ctx) and not ctx.log.exists()


def test_refuse_impostor_endpoint(ctx):
    path = runtime._endpoint()
    path.write_bytes(b"private-value")
    assert cli.main() == 4 and reason(ctx) == "admission_closed"
    assert path.read_bytes() == b"private-value"
    assert not rows(ctx)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux ucred layout")
@pytest.mark.parametrize("case", ["other_uid", "unreadable", "short"])
def test_refuse_peer_before_reading_proposal(ctx, case):
    server, conn = MagicMock(), MagicMock()
    server.accept.return_value = (conn, None)
    if case == "other_uid":
        conn.getsockopt.return_value = struct.pack("@iII", 42, os.geteuid() + 1, 0)
    elif case == "unreadable":
        conn.getsockopt.side_effect = OSError
    else:
        conn.getsockopt.return_value = b""
    runtime._serve_once(server, ctx.host, ctx.session)
    conn.recv.assert_not_called()
    conn.sendall.assert_called_once_with(bytes([4]))
    assert reason(ctx) == "admission_closed"
    assert not rows(ctx) and not ctx.log.exists()


def test_refuse_host_before_sending_bytes(ctx, monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(runtime.socket, "socket", lambda *args: client)
    monkeypatch.setattr(runtime, "_private_parent", lambda *args: None)
    monkeypatch.setattr(runtime, "_same_account", lambda conn: False)
    info = SimpleNamespace(st_uid=os.geteuid(), st_mode=runtime.stat.S_IFSOCK)
    monkeypatch.setattr(
        runtime, "os", SimpleNamespace(stat=lambda *a, **kw: info, geteuid=os.geteuid)
    )
    with pytest.raises(OSError, match="Untrusted supervisor peer"):
        runtime.submit(MISSION.read_bytes(), ctx.data)
    client.__enter__.return_value.sendall.assert_not_called()


@pytest.mark.parametrize(
    "error", [OSError("AF_UNIX path too long"), OSError(runtime.errno.ENAMETOOLONG, "long")]
)
def test_socket_path_diagnostic(error):
    server = MagicMock()
    server.bind.side_effect = error
    with pytest.raises(OSError, match="shorter home directory"):
        runtime._bind(server, Path("/private/dry-run.sock"))
    server.bind.side_effect = FileExistsError()
    with pytest.raises(FileExistsError):
        runtime._bind(server, Path("/private/dry-run.sock"))


def test_fresh_session_in_same_process(ctx):
    old = ctx.session
    ctx.registry.stop()
    ctx.registry.enable(ctx.pin)
    assert run_cli(ctx) == 4 and reason(ctx) == "admission_closed"
    assert not rows(ctx)
    reopen(ctx)
    assert ctx.host.run(old, MISSION.read_bytes(), ctx.data) == 4
    assert run_cli(ctx) == 0
    assert len(rows(ctx)) == ctx.host.handoffs == 1


def test_portable_peer_identity(monkeypatch):
    monkeypatch.setattr(runtime, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(runtime, "os", SimpleNamespace(geteuid=lambda: 1000))
    assert runtime._same_account(SimpleNamespace(getpeereid=lambda: (1000, 10)))
    assert not runtime._same_account(SimpleNamespace(getpeereid=lambda: (999, 10)))
    assert runtime._same_account(SimpleNamespace())


def test_dry_run_rejects_extreme_holds_before_reservation(ctx, huge_holds):
    assert ctx.host.run(ctx.session, json.dumps(huge_holds).encode(), ctx.data) == 2
    assert reason(ctx) == "mission_load_error"
    assert not rows(ctx) and ctx.host.handoffs == 0
