"""Collect synthetic model evidence. No external SDK, aircraft or production keys."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from importlib.metadata import version
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nightjar import supervised_run
from nightjar.approval import build_approval_payload, sign_approval
from nightjar.audit import default_audit_directory
from nightjar.audit_chain import verify_audit
from nightjar.key_registry import OfflineRegistry, fingerprint
from nightjar.mavsdk_executor import MavsdkExecutorError, SimulationHost
from nightjar.policy import PolicyLimits
from nightjar.registry_approval import EnvelopeV2, PayloadV2, inspect_signature
from nightjar.security import mission_sha256
from nightjar.simulation import Simulation, simulation_home

ROOT = Path(__file__).resolve().parents[1]
# Test-only redirection to an isolated socket. No production endpoint override.
CLIENT = """
import sys
from pathlib import Path
from nightjar import supervised_run, cli
from scripts.model_acceptance import check_imports
check_imports(Path.cwd())
endpoint = Path(sys.argv.pop(1))
supervised_run._endpoint = lambda: endpoint
code = cli.main()
check_imports(Path.cwd())
raise SystemExit(code)
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_imports(root: Path):
    for name, module in tuple(sys.modules.items()):
        if name != "nightjar" and not name.startswith("nightjar."):
            continue
        expected = root / "src" / Path(*name.split("."))
        if hasattr(module, "__path__"):
            expected /= "__init__"
        origin = getattr(module, "__file__", None)
        require(
            origin and Path(origin).resolve() == expected.with_suffix(".py"),
            f"{name} loaded outside this checkout. Install this checkout in editable mode.",
        )


def clean_revision(root: Path):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()

    require(Path(git("rev-parse", "--show-toplevel")).resolve() == root, "Wrong Git root")
    revision = git("rev-parse", "--verify", "HEAD")
    paths = ("src", "scripts", "missions", "pyproject.toml")
    changes = git("status", "--porcelain", "--untracked-files=all", "--", *paths)
    require(not changes, "Evidence requires clean source files")
    return revision


def issue(key, pin, mission, executor):
    body = build_approval_payload(
        mission=mission,
        limits=PolicyLimits(),
        executor=executor,
        home=simulation_home(),
        ttl_seconds=300,
    )
    payload = PayloadV2(
        **body.model_dump(),
        approval_version="nightjar-approval-v2",
        installation_id=str(pin.installation_id),
        key_id=pin.key_id,
    )
    signed = sign_approval(key, payload)
    return (
        EnvelopeV2(payload=payload, signature_b64=signed.signature_b64).model_dump_json().encode()
    )


def dispatch(host, session, root, folder, transport):
    proposal = folder / "mission.json"
    approval = folder / "signed.json"
    if transport == "direct":
        return host.run(session, proposal.read_bytes(), approval.read_bytes())
    endpoint = root / "dry-run.sock"
    cmd = [
        sys.executable,
        "-c",
        CLIENT,
        str(endpoint),
        "run",
        str(proposal),
        "--executor",
        "mavsdk-sim",
        "--in-process",
        "--approval-file",
        str(approval),
    ]
    with (
        patch.object(supervised_run, "_endpoint", return_value=endpoint),
        ThreadPoolExecutor(1) as pool,
        supervised_run.listener(host, session) as serve,
    ):
        job = pool.submit(serve)
        try:
            result = subprocess.run(
                cmd, check=False, cwd=ROOT, capture_output=True, text=True, timeout=30
            )
            job.result(timeout=3)
        finally:
            # Unblock accept if a broken child never connected.
            if not job.done():
                import socket

                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                    conn.settimeout(1)
                    conn.connect(str(endpoint.with_name("simulation.sock")))
                    conn.shutdown(socket.SHUT_WR)
        require(not result.stderr, "Unexpected client diagnostic")
        return result.returncode


def inspect_log(path):
    from io import BytesIO

    raw = path.read_bytes()
    with BytesIO(raw) as stream:
        checked = verify_audit(stream)
    records = [json.loads(line) for line in raw.splitlines()]
    return raw, records, {"head": checked.head, "records": checked.records}


def collect(output: Path, transport: str):
    require(
        os.name == "posix" and transport in ("direct", "socket"),
        "Expected POSIX and explicit transport",
    )
    check_imports(ROOT)
    commit = clean_revision(ROOT)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {
        "scope": "in-process model only",
        "transport": transport,
        "commit": commit,
        "source_changed": False,
        "dependencies": {
            name: version(name) for name in ("cryptography", "PyNaCl", "pydantic", "pydantic-core")
        },
        "python": platform.python_version(),
        "scenarios": [],
    }
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        for name in ("admin", "state"):
            (root / name).mkdir(mode=0o700)
        reg = OfflineRegistry(root / "admin", root / "state" / "keys.db")
        key = Ed25519PrivateKey.generate()
        pub = key.public_key()
        pin = reg.provision(
            pub, purpose="mavsdk-sim", confirmed=fingerprint(pub), operator="fixture"
        )
        report["pin"] = pin.model_dump(mode="json")
        report["public_key_hex"] = pub.public_bytes_raw().hex()
        host = SimulationHost(reg)
        session = host.publish_stop(host.stop())
        require(session.durable, "Initial stop failed")
        reg.enable(pin)
        require(host.enable(session, pin), "Cannot enable host")
        data = json.loads((ROOT / "missions/mavsdk_simulation_mission.json").read_bytes())
        data["actions"][1]["duration_seconds"] = 1
        proposal = json.dumps(data, sort_keys=True).encode()
        mission = supervised_run.parse_mission(proposal)
        expected_hash = mission_sha256(mission)

        def spent():
            with closing(sqlite3.connect(reg.database)) as db:
                return db.execute("SELECT COUNT(*) FROM consumed_approvals").fetchone()[0]

        def case(name, approval, expected_code, delta, transitions, reason=None, recovery=None):
            folder = output / name
            folder.mkdir()
            (folder / "mission.json").write_bytes(proposal)
            (folder / "signed.json").write_bytes(approval)
            inspect_signature(approval, pub)
            model = Simulation()
            before = spent()
            initial = host.handoffs
            result = {"name": name}

            async def stop_after_arm():
                require(model.phase == "armed", "Stop missed model transition")
                start = time.monotonic()
                receipt = host.stop()
                elapsed = time.monotonic() - start
                require(receipt.closed and elapsed < 2, "Stop unconfirmed or late")
                result["stop_seconds"] = elapsed

            async def lost_reply():
                require(model.phase == "air", "Failure missed model transition")
                raise MavsdkExecutorError("Injected model acknowledgement loss")

            if name == "stop":
                model.acknowledge_arm = stop_after_arm
            if name == "recovery":
                model.acknowledge_takeoff = lost_reply
            with (
                patch.dict(os.environ, {"XDG_STATE_HOME": str(root / name)}),
                patch("nightjar.mavsdk_executor.Simulation", return_value=model),
            ):
                code = dispatch(host, session, root, folder, transport)
                audit = default_audit_directory()
            require(
                code == expected_code and spent() - before == delta,
                f"{name} outcome or nonce mismatch",
            )
            require(
                host.handoffs - initial == transitions and model.phase == "ground",
                f"{name} state mismatch",
            )
            lifecycle = audit / f"{mission.mission_id}.jsonl"
            ledger = audit / "rejections.jsonl"
            require(lifecycle.exists() == bool(transitions), f"{name} lifecycle mismatch")
            require(ledger.exists() == bool(reason), f"{name} ledger mismatch")
            logs = {}
            for path in (ledger, lifecycle):
                if not path.exists():
                    continue
                raw, records, logs[path.name] = inspect_log(path)
                require(
                    all(r["mission_id"] == str(mission.mission_id) for r in records),
                    "Wrong mission",
                )
                first = records[0]["details"]
                require(first["mission_sha256"] == expected_hash, "Wrong mission digest")
                if path == ledger:
                    require(
                        len(records) == 1
                        and first["reason_code"] == reason
                        and first["exit_code"] == code,
                        "Wrong refusal",
                    )
                else:
                    require(
                        records[0]["event"] == "mission_started"
                        and first["simulation_only"] is True
                        and first["key_id"] == pin.key_id
                        and first["installation_id"] == str(pin.installation_id)
                        and first["installation_purpose"] == pin.purpose,
                        "Wrong provenance",
                    )
                    last = records[-1]
                    if recovery:
                        require(
                            last["event"] == "mission_failed"
                            and last["details"]["recovery_status"] == recovery
                            and last["details"]["recovery_error_type"] is None,
                            "Missing recovery",
                        )
                    else:
                        require(
                            last["event"] == "mission_completed"
                            and sum(r["event"] == "action_completed" for r in records) == 3,
                            "Incomplete simulation",
                        )
                (folder / path.name).write_bytes(raw)
            result.update(
                exit_code=code,
                nonce_delta=delta,
                transitions=transitions,
                reason=reason,
                recovery=recovery,
                logs=logs,
            )
            report["scenarios"].append(result)

        try:
            signed = issue(key, pin, mission, pin.purpose)
            case("success", signed, 0, 1, 2)
            case("replay", signed, 4, 0, 0, "approval_replay")
            case("wrong-executor", issue(key, pin, mission, "dry-run"), 4, 0, 0, "approval_invalid")
            case(
                "recovery",
                issue(key, pin, mission, pin.purpose),
                5,
                1,
                2,
                recovery="landing_confirmed",
            )
            case(
                "stop",
                issue(key, pin, mission, pin.purpose),
                4,
                1,
                1,
                "admission_closed",
                "disarm_accepted",
            )
            session = host.publish_stop(host.stop())
            require(session.durable, "Stop publication failed")
            reg.enable(pin)
            require(host.enable(session, pin), "Fresh session unavailable")
            revoked_approval = issue(key, pin, mission, pin.purpose)
            revoked = reg.revoke(pin, operator="fixture")
            require(reg.inspect() == revoked and revoked.key_id is None, "Revocation unconfirmed")
            report["revoked_pin"] = revoked.model_dump(mode="json")
            case("revoked", revoked_approval, 4, 0, 0, "admission_closed")
        finally:
            require(host.publish_stop(host.stop()).durable, "Final stop unconfirmed")
        require(not reg._load().enabled and spent() == 3, "Final state mismatch")
    report["sha256"] = {
        str(f.relative_to(output)): hashlib.sha256(f.read_bytes()).hexdigest()
        for f in sorted(output.glob("*/*"))
        if f.is_file()
    }
    check_imports(ROOT)
    require(clean_revision(ROOT) == commit, "Git revision changed during collection")
    (output / "manifest.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--transport", choices=("direct", "socket"), required=True)
    args = parser.parse_args()
    for scenario in collect(args.output.resolve(), args.transport)["scenarios"]:
        print(scenario["name"], scenario["exit_code"], "PASS")
