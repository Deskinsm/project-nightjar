import json
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from nightjar import approve, cli, keygen
from nightjar.home import snapshot_from_telemetry
from nightjar.key_registry import OfflineRegistry, fingerprint
from nightjar.policy import PolicyLimits
from nightjar.registry_approval import inspect_signature, reserve_approval
from nightjar.replay import ApprovalReplayError
from nightjar.security import mission_sha256

PASSWORD = "only for disposable tests"
PROPOSAL = 'fake "APPROVED"\\\n\r\x1b[2J\x7f\u202e雪\nAPPROVE'
ROOT = Path(__file__).parents[1]


@pytest.fixture(scope="module")
def material():
    if os.name != "posix":
        pytest.skip("POSIX signing")
    from Cryptodome.PublicKey import ECC

    return keygen._generate(PASSWORD.encode(), ECC.generate)


@pytest.fixture
def review(tmp_path, monkeypatch, material):
    pem, public, key_id = material
    tmp_path = tmp_path.resolve()
    private = tmp_path / "private.pem"
    private.write_bytes(pem)
    private.chmod(0o600)
    (tmp_path / "public.pem").write_bytes(public)
    mission = tmp_path / "mission.json"
    proposal = json.loads((ROOT / "missions/mavsdk_simulation_mission.json").read_text())
    proposal["description"] = PROPOSAL
    mission.write_text(json.dumps(proposal))
    home = tmp_path / "home.json"
    home.write_text(
        snapshot_from_telemetry(
            latitude_deg=45.5, longitude_deg=-122.5, absolute_altitude_m=42
        ).model_dump_json()
    )
    output = tmp_path / "approval.json"
    args = [
        "nightjar",
        "approve",
        str(mission),
        "--home",
        str(home),
        "--private-key",
        str(private),
        "--key-id",
        key_id,
        "--installation-id",
        str(uuid4()),
        "--executor",
        "mavsdk-sim",
        "--output",
        str(output),
    ]
    monkeypatch.setattr(sys, "argv", args)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(approve.getpass, "getpass", lambda prompt: PASSWORD)
    monkeypatch.setattr(approve, "_confirm", lambda text: pytest.fail("unexpected confirmation"))
    return output


def option(name, value):
    sys.argv[sys.argv.index(name) + 1] = str(value)


def test_old_executor_cannot_be_signed(review, monkeypatch):
    option("--executor", "mavsdk")
    monkeypatch.setattr(approve, "_unlock", lambda *a: pytest.fail("unlocked"))
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2 and not review.exists()


def test_review_to_one_reservation(review, monkeypatch, capsys):
    directory = review.parent
    admin, state = directory / "admin", directory / "state"
    for d in [admin, state]:
        d.mkdir(mode=0o700)
    registry = OfflineRegistry(admin, state / "registry.db")
    pub = cli.load_ed25519_public_key(directory / "public.pem")
    pin = registry.provision(
        pub, purpose="mavsdk-sim", confirmed=fingerprint(pub), operator="admin"
    )
    registry.enable(pin)
    option("--installation-id", pin.installation_id)
    mission = cli.load_mission(directory / "mission.json")
    screens = []

    def confirm(text):
        screens.append(text)
        assert not review.exists()
        return True

    monkeypatch.setattr(approve, "_confirm", confirm)
    assert cli.main() == 0
    assert stat.S_IMODE(review.stat().st_mode) == 0o600
    (screen,) = screens
    assert screen.isascii()
    assert all(c.isprintable() or c == "\n" for c in screen)
    assert "Untrusted proposal text  " + json.dumps(PROPOSAL) + "\n" in screen
    for value in [
        mission_sha256(mission),
        pin.key_id,
        str(pin.installation_id),
        "home_ned_v1",
        "Snapshot time (unsigned, unverified)",
        "age at review",
        "takeoff",
        "altitude_m=5.0",
        "10 / 120 s",
        "less than 20 s",
        "mavsdk-sim",
        "-122.5000000",
    ]:
        assert value in screen
    out, err = capsys.readouterr()
    assert "Reserve before" in out and "Expires at" in out
    assert not err and PASSWORD not in out + screen
    data = review.read_bytes()
    assert b"captured_at" not in data

    def reserve():
        return reserve_approval(
            registry=registry,
            data=data,
            mission=mission,
            limits=PolicyLimits(),
            expected_executor="mavsdk-sim",
        )

    payload = reserve()
    assert payload.expires_at_unix - payload.issued_at_unix == 120
    assert payload.mission_sha256 == mission_sha256(mission)
    with pytest.raises(ApprovalReplayError):
        reserve()


@pytest.mark.parametrize("ttl", [0, 99, 100, 101, 119, 301])
def test_ttl_before_unlock(review, monkeypatch, ttl):
    sys.argv.extend(["--ttl-seconds", str(ttl)])
    monkeypatch.setattr(approve, "_unlock", lambda *a: pytest.fail("unlocked"))
    assert cli.main() == 2 and not review.exists()


@pytest.mark.parametrize(
    "case",
    [
        "unsafe",
        "symlink",
        "hardlink",
        "unencrypted",
        "profile",
        "duplicate",
        "wrong_source",
        "bad_home",
        "policy",
        "unsupported",
        "pipe",
        "existing",
        "no_id",
        "large",
    ],
)
def test_refuse_before_password(review, case, monkeypatch):
    monkeypatch.setattr(approve.getpass, "getpass", lambda _: pytest.fail("password requested"))
    key = review.parent / "private.pem"
    home = review.parent / "home.json"
    mission = review.parent / "mission.json"
    if case == "unsafe":
        key.chmod(0o644)
    elif case == "symlink":
        key.rename(key.with_suffix(".bak"))
        key.symlink_to(key.with_suffix(".bak"))
    elif case == "hardlink":
        os.link(key, key.with_suffix(".bak"))
    elif case == "unencrypted":
        key.write_bytes(b"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----")
    elif case == "profile":
        import base64

        lines = key.read_bytes().splitlines()
        der = base64.b64decode(b"".join(lines[1:-1]))
        # Alter the scrypt N parameter without running the altered KDF.
        changed = der.replace(bytes.fromhex("0203020000"), bytes.fromhex("0203040000"), 1)
        assert changed != der
        key.write_bytes(b"\n".join([lines[0], base64.b64encode(changed), lines[-1]]))
    elif case == "duplicate":
        mission.write_text('{"description":"duplicate",' + mission.read_text()[1:])
    elif case == "wrong_source":
        home.write_text(home.read_text().replace("telemetry", "planner"))
    elif case == "bad_home":
        home.write_text(home.read_text().replace("45.5", "95.5"))
    elif case == "policy":
        mission.write_text(mission.read_text().replace('"altitude_m": 5', '"altitude_m": 25'))
    elif case == "unsupported":
        mission.write_bytes((ROOT / "missions/example_mission.json").read_bytes())
    elif case == "pipe":
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    elif case == "existing":
        review.write_bytes(b"original")
    elif case == "no_id":
        proposal = json.loads(mission.read_text())
        del proposal["mission_id"]
        mission.write_text(json.dumps(proposal))
    elif case == "large":
        mission.write_bytes(mission.read_bytes() + b" " * 65536)
    assert cli.main() != 0
    if case == "existing":
        assert review.read_bytes() == b"original"
    else:
        assert not review.exists()


@pytest.mark.parametrize("case", ["wrong_key", "wrong_password", "interrupt"])
def test_no_secret_on_failure(review, case, monkeypatch, capsys):
    if case == "wrong_key":
        option("--key-id", "0" * 64)
    elif case == "wrong_password":
        monkeypatch.setattr(approve.getpass, "getpass", lambda prompt: PASSWORD + "wrong")
    else:

        def cancel(prompt):
            raise KeyboardInterrupt

        monkeypatch.setattr(approve.getpass, "getpass", cancel)
    assert cli.main() != 0 and not review.exists()
    out, err = capsys.readouterr()
    for value in (PASSWORD, "PRIVATE KEY", PROPOSAL, str(review.parent)):
        assert value not in out + err


@pytest.mark.parametrize(
    "case", ["cancel", "mission.json", "home.json", "private.pem", "compete", "permissions"]
)
def test_review_changes(review, case, monkeypatch):

    def respond(text):
        if case == "cancel":
            return False
        if case == "compete":
            review.write_bytes(b"other")
        elif case == "permissions":
            review.parent.chmod(0o755)
        else:
            (review.parent / case).write_bytes(b"changed")
        return True

    monkeypatch.setattr(approve, "_confirm", respond)
    assert cli.main() != 0
    if case == "compete":
        assert review.read_bytes() == b"other"
    else:
        assert not review.exists()


def test_dry_run_and_fresh_nonce(review, monkeypatch):
    option("--executor", "dry-run")
    sys.argv.extend(["--ttl-seconds", "60"])
    (review.parent / "mission.json").write_bytes(
        (ROOT / "missions/example_mission.json").read_bytes()
    )
    pub = cli.load_ed25519_public_key(review.parent / "public.pem")
    clock = [1800000000]

    def confirm(text):
        assert "return_home" in text and "60 s from signing" in text
        assert "More than 100" not in text
        clock[0] += 90
        return True

    monkeypatch.setattr(approve, "_confirm", confirm)
    monkeypatch.setattr(approve.time, "time", lambda: clock[0])
    nonces = set()
    for path in [review, review.with_suffix(".second")]:
        option("--output", path)
        assert cli.main() == 0
        inspect_signature(path.read_bytes(), pub)
        body = json.loads(path.read_bytes())["payload"]
        assert body["issued_at_unix"] == clock[0]
        nonces.add(body["nonce"])
    assert len(nonces) == 2


def test_non_posix_refusal(monkeypatch, capsys):
    with monkeypatch.context() as patch:
        patch.setattr(approve.os, "name", "nt")
        result = approve.run_approve(approve.Namespace())
    assert result == 2
    assert "POSIX" in capsys.readouterr().err


@pytest.mark.parametrize("timestamp", ["2026-12-10T08:15:10-08:00", "2026-12-10T16:15:10Z"])
def test_snapshot_age(timestamp):
    now = datetime(2026, 12, 13, 17, 17, 13, tzinfo=timezone.utc)
    assert (
        approve._capture_summary(timestamp, now)
        == "2026-12-10T16:15:10+00:00  |  age at review 3d 1h 2m 3s"
    )


@pytest.mark.parametrize(
    "timestamp",
    ["2026-12-13T10:00:00", "2026-02-30T00:00:00Z", "2026-12-10T00:00:00Z\n\x1b[2JAPPROVE\u202e"],
)
def test_untrusted_snapshot_time(timestamp):
    assert approve._capture_summary(timestamp, datetime.now(timezone.utc)).startswith("unknown (")


def test_future_snapshot():
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    assert "future timestamp" in approve._capture_summary("2026-12-13T00:00:00.001Z", now)
