from __future__ import annotations

import json
import sqlite3
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nightjar.approval import build_approval_payload, sign_approval
from nightjar.cli import load_mission, main
from nightjar.home import snapshot_from_telemetry
from nightjar.policy import PolicyLimits
from nightjar.security import mission_sha256

DEFAULT_HOME = snapshot_from_telemetry(
    latitude_deg=47.3977419,
    longitude_deg=8.5455938,
    absolute_altitude_m=488.0,
    captured_at="2026-01-01T00:00:00+00:00",
)


def write_public_key(
    path: Path,
    private_key: Ed25519PrivateKey,
) -> None:
    pem = private_key.public_key().public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    path.write_bytes(pem)


def create_authorization_files(
    tmp_path: Path,
) -> tuple[Path, Path, Path, Ed25519PrivateKey]:
    mission_path = Path("missions/example_mission.json").resolve()
    mission = load_mission(mission_path)
    private_key = Ed25519PrivateKey.generate()

    payload = build_approval_payload(
        mission=mission,
        limits=PolicyLimits(),
        executor="dry-run",
        home=DEFAULT_HOME,
        ttl_seconds=300,
        now_unix=int(time.time()),
        nonce="n" * 32,
    )

    approval_path = tmp_path / "approval.json"
    approval_path.write_text(
        sign_approval(private_key, payload).model_dump_json(indent=2),
        encoding="utf-8",
    )

    public_key_path = tmp_path / "approver-public.pem"
    write_public_key(public_key_path, private_key)

    return (
        mission_path,
        approval_path,
        public_key_path,
        private_key,
    )


def run_authorized_cli(
    monkeypatch,
    *,
    mission_path: Path,
    approval_path: Path,
    public_key_path: Path,
    nonce_db: Path,
) -> int:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "nightjar",
            "run",
            str(mission_path),
            "--executor",
            "dry-run",
            "--approval-file",
            str(approval_path),
            "--public-key-file",
            str(public_key_path),
            "--nonce-db",
            str(nonce_db),
        ],
    )

    return main()


def test_signed_approval_executes_once(
    monkeypatch,
    tmp_path: Path,
    capsys,
    ledger,
) -> None:
    mission, approval, public_key, _ = create_authorization_files(tmp_path)
    nonce_db = tmp_path / "approvals.sqlite3"

    monkeypatch.chdir(tmp_path)

    first_result = run_authorized_cli(
        monkeypatch,
        mission_path=mission,
        approval_path=approval,
        public_key_path=public_key,
        nonce_db=nonce_db,
    )

    assert first_result == 0
    assert not ledger.exists()
    assert "Signed approval verified and consumed." in capsys.readouterr().out

    second_result = run_authorized_cli(
        monkeypatch,
        mission_path=mission,
        approval_path=approval,
        public_key_path=public_key,
        nonce_db=nonce_db,
    )

    output = capsys.readouterr().out

    assert second_result == 4
    record = json.loads(ledger.read_text())
    assert record["event"] == "mission_rejected"
    assert record["mission_id"] == str(load_mission(mission).mission_id)
    assert record["details"]["reason_code"] == "approval_replay"
    assert record["details"]["mission_sha256"] == mission_sha256(load_mission(mission))
    assert record["details"]["executor"] == "dry-run"
    assert "n" * 32 not in ledger.read_text()
    assert "already been used" in output


def test_invalid_signature_does_not_consume_approval(
    monkeypatch,
    tmp_path: Path,
    capsys,
    ledger,
) -> None:
    mission, approval, public_key, trusted_private_key = create_authorization_files(tmp_path)
    nonce_db = tmp_path / "approvals.sqlite3"

    untrusted_private_key = Ed25519PrivateKey.generate()
    write_public_key(public_key, untrusted_private_key)

    first_result = run_authorized_cli(
        monkeypatch,
        mission_path=mission,
        approval_path=approval,
        public_key_path=public_key,
        nonce_db=nonce_db,
    )

    assert first_result == 4
    assert json.loads(ledger.read_text())["details"]["reason_code"] == "approval_invalid"
    assert "signature is invalid" in capsys.readouterr().out

    write_public_key(public_key, trusted_private_key)

    second_result = run_authorized_cli(
        monkeypatch,
        mission_path=mission,
        approval_path=approval,
        public_key_path=public_key,
        nonce_db=nonce_db,
    )

    assert second_result == 0
    assert "Signed approval verified and consumed." in capsys.readouterr().out


def test_validation_rejections_append_without_raw_inputs(monkeypatch, ledger, tmp_path, capsys):
    invalid = tmp_path / "private-name.json"
    invalid.write_text('{"description":"private-value"}')
    for path, code in [
        (invalid, 2),
        ("missions/rejected_mission.json", 1),
        ("missions/example_mission.json", 0),
    ]:
        monkeypatch.setattr(sys, "argv", ["nightjar", "validate", str(path)])
        assert main() == code
    raw = ledger.read_text()
    assert "private" not in raw
    bad, policy = map(json.loads, raw.splitlines())
    assert bad["mission_id"] is None
    assert bad["details"]["mission_sha256"] is None
    assert bad["details"]["reason_code"] == "mission_load_error"
    assert policy["details"]["reason_code"] == "policy_violation"
    assert "altitude 500.0" in capsys.readouterr().out
    assert policy["details"]["message"] == "Mission violates policy."
    assert "500.0" not in raw
    assert policy["details"]["command"] == "validate"
    assert policy["details"]["executor"] is None


@pytest.mark.parametrize("failure", ["hash", "append"])
def test_ledger_failure_preserves_refusal(monkeypatch, ledger, capsys, failure):
    def fail_hash(mission):
        raise ValueError("sensitive")

    if failure == "hash":
        monkeypatch.setattr("nightjar.audit.mission_sha256", fail_hash)
    else:
        ledger.mkdir(parents=True)
    monkeypatch.setattr(sys, "argv", ["nightjar", "validate", "missions/rejected_mission.json"])
    assert main() == 1
    warning = capsys.readouterr().err
    assert "event=mission_rejected" in warning
    assert "sensitive" not in warning and str(ledger) not in warning


@pytest.mark.parametrize("code,reason", [(3, "authorization_load_error"), (4, "nonce_store_error")])
def test_material_and_store_errors(monkeypatch, tmp_path, ledger, code, reason):
    mission, approval, key, _ = create_authorization_files(tmp_path)

    def fail_store(*args, **kwargs):
        raise sqlite3.Error("private-value")

    if code == 3:
        approval.write_text('{"secret":"private-value"}')
    else:
        monkeypatch.setattr("nightjar.cli.SQLiteNonceStore.consume", fail_store)
    assert (
        run_authorized_cli(
            monkeypatch,
            mission_path=mission,
            approval_path=approval,
            public_key_path=key,
            nonce_db=tmp_path / "nonce.db",
        )
        == code
    )
    assert json.loads(ledger.read_text())["details"]["reason_code"] == reason
    assert "private-value" not in ledger.read_text()


def test_busy_ledger_preserves_exit_code(monkeypatch, ledger, capsys):
    from nightjar.audit import _lock_ledger

    ledger.parent.mkdir(parents=True)
    monkeypatch.setattr(sys, "argv", ["nightjar", "validate", "missions/rejected_mission.json"])
    with ledger.with_suffix(".jsonl.lock").open("a+b") as lock:
        _lock_ledger(lock.fileno())
        assert main() == 1
    assert "TimeoutError" in capsys.readouterr().err
    assert not ledger.exists()
    assert main() == 1
    assert json.loads(ledger.read_text())["details"]["exit_code"] == 1
