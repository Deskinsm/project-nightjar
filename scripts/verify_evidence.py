"""Read-only checks for Nightjar 1.5 simulation evidence. No collection or dispatch."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from nightjar.approval import verify_signature
from nightjar.audit_chain import verify_audit
from nightjar.key_validation import valid_ed25519_point
from nightjar.models import Mission
from nightjar.policy import PolicyLimits
from nightjar.registry_approval import parse_approval, unique_fields
from nightjar.security import canonical_json_bytes, mission_sha256, policy_sha256, sha256_hex

SIM = "mavsdk-sim"
LEGACY = "f23986ac6c1b7373b8a4b11c010f4af665ceebec"
# Reviewed mission.json bytes after the fixture shortens the hold to one second.
MISSION_FILE = "dd224a61849a6d1f26519c6762470ca6be4daa5c6f7d588e6c9953401c6739ad"
HOME = {
    "latitude_e7": 473977419,
    "longitude_e7": 85455938,
    "altitude_mm": 488000,
    "source": "telemetry",
}
# Exit, new reservations, transitions, rejection reason, recovery.
CASES = {
    "success": (0, 1, 2, None, None),
    "replay": (4, 0, 0, "approval_replay", None),
    "wrong-executor": (4, 0, 0, "approval_invalid", None),
    "recovery": (5, 1, 2, None, "landing_confirmed"),
    "stop": (4, 1, 1, "admission_closed", "disarm_accepted"),
    "revoked": (4, 0, 0, "admission_closed", None),
}
MESSAGES = {
    "approval_replay": "Approval nonce has already been used.",
    "approval_invalid": "Approval verification failed.",
    "admission_closed": "Supervised admission unavailable.",
}


class Rejected(ValueError):
    """Only fixed diagnostics may reach the terminal."""


def require(condition, message):
    if not condition:
        raise Rejected(message)


def same(actual, expected, message):
    # Python equality alone would let False stand in for 0.
    require(canonical_json_bytes(actual) == canonical_json_bytes(expected), message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)


@contextmanager
def directory(name, expected, parent=None):
    """Open one fixed component without following links. Bound directory enumeration."""
    fd = os.open(name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        missing = set(expected)
        with os.scandir(fd) as entries:
            for entry in entries:
                require(entry.name in missing, "Unexpected bundle entry")
                missing.remove(entry.name)
        require(not missing, "Missing bundle entry")
        yield fd
    finally:
        os.close(fd)


def read(fd, name, limit=65536):
    # Only verifier-defined basenames are ever opened. Never use manifest paths.
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "Unsafe file")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(os.path.samestat(before, info) and info.st_nlink == 1, "File changed")
        raw = stream.read(limit + 1)
        require(len(raw) <= limit, "Oversized file")
        return raw


def pin_fields(pin, *, legacy=False, revoked=False):
    identity = pin["installation_id"]
    require(str(UUID(identity)) == identity, "Invalid installation ID")
    for field in ("history_sha256", "key_id"):
        if field == "key_id" and revoked:
            continue
        require(re.fullmatch("[0-9a-f]{64}", pin[field]), "Invalid pin hash")
    expected = {
        "installation_id": identity,
        "generation": 2 if revoked else 1,
        "history_sha256": pin["history_sha256"],
        "key_id": None if revoked else pin["key_id"],
    }
    if not legacy:
        expected["purpose"] = SIM
    same(pin, expected, "Wrong installation pin")


# The f23986a rehearsal creates only these tables and their two implicit indexes.
LEGACY_TABLES = {
    "key_changes": (
        "CREATE TABLE key_changes ( generation INTEGER PRIMARY KEY, installation TEXT NOT NULL, "
        "operation TEXT NOT NULL, old_id TEXT, new_id TEXT UNIQUE, public_key BLOB, "
        "operator TEXT NOT NULL, changed_utc TEXT NOT NULL )"
    ),
    "consumed_approvals": (
        "CREATE TABLE consumed_approvals ( nonce TEXT PRIMARY KEY, mission_sha256 TEXT NOT NULL, "
        "policy_sha256 TEXT NOT NULL, executor TEXT NOT NULL, expires_at_unix INTEGER NOT NULL, "
        "consumed_at_unix INTEGER NOT NULL, key_id TEXT)"
    ),
}


def archived_enrollment(raw):
    """Read only the hashed bytes, never SQLite paths or sidecars from the bundle."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp).resolve() / "legacy.db"
        path.write_bytes(raw)
        uri = path.as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            require(
                db.execute("PRAGMA trusted_schema").fetchone() == (0,),
                "Unsafe SQLite configuration",
            )
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA cell_size_check=ON")
            db.execute("PRAGMA temp_store=MEMORY")
            budget = iter(range(2000))
            db.set_progress_handler(lambda: int(next(budget, None) is None), 1000)
            # Require the ordinary tables from the pinned fixture before querying them.
            schema = db.execute("SELECT type, name, sql FROM sqlite_master LIMIT 5").fetchall()
            require(len(schema) == 4, "Unexpected legacy schema")
            tables = {
                name: " ".join(sql.split()).replace(" ,", ",")
                for kind, name, sql in schema
                if kind == "table"
            }
            indexes = {name for kind, name, sql in schema if kind == "index" and sql is None}
            require(
                tables == LEGACY_TABLES
                and indexes == {f"sqlite_autoindex_{table}_1" for table in LEGACY_TABLES},
                "Unexpected legacy schema",
            )
            require(db.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)], "Corrupt archive")
            require(
                db.execute("SELECT 1 FROM consumed_approvals LIMIT 1").fetchone() is None,
                "Unexpected legacy reservation",
            )
            rows = db.execute("SELECT * FROM key_changes NOT INDEXED LIMIT 2").fetchall()
            require(len(rows) == 1, "Expected only the initial enrollment")
            return rows[0]


def check_legacy_pin(raw, old):
    # f23986a hashes the eight fields of its sole enrollment, with the public key in hex.
    row = archived_enrollment(raw)
    generation, installation, operation, previous, key_id, public, operator, changed = row
    require(
        generation == 1
        and installation == old["installation_id"]
        and operation == "enroll"
        and previous is None
        and operator == "fixture"
        and isinstance(public, bytes)
        and valid_ed25519_point(public)
        and digest(public) == key_id == old["key_id"],
        "Archived enrollment mismatch",
    )
    utc_time(changed)
    history = sha256_hex([*row[:5], public.hex(), operator, changed])
    require(history == old["history_sha256"], "Archived history mismatch")


def utc_time(value):
    timestamp = datetime.fromisoformat(value)
    require(timestamp.isoformat() == value and value.endswith("+00:00"), "Invalid UTC time")
    return timestamp


def migration(root, report, commit, private):
    old, new = report["old_pin"], report["new_pin"]
    pin_fields(old, legacy=True)
    pin_fields(new)
    for field in ("installation_id", "key_id", "history_sha256"):
        require(old[field] != new[field], "Reused migration identity")
    hashes = report["archive_sha256"]
    files = {"admin/control.json", "admin/admin.lock", "state/registry.db"}
    require(isinstance(hashes, dict) and set(hashes) == files, "Incomplete archive inventory")
    for value in hashes.values():
        require(re.fullmatch("[0-9a-f]{64}", value), "Invalid archive digest")
    require(hashes["admin/admin.lock"] == digest(b""), "Unexpected lock contents")
    same(
        report,
        {
            "scope": "disposable registry rehearsal only",
            "source_commit": LEGACY,
            "destination_commit": commit,
            "old_pin": old,
            "new_pin": new,
            "archive_sha256": hashes,
            "old_stop": {"closed": True, "durable": True, "enabled": False},
            "missing_purpose_error": "Invalid or pre-purpose control file",
            "host_enable": {"dry-run": False, SIM: True},
            "new_signature_checked": True,
            "handoffs": 0,
        },
        "Migration report mismatch",
    )
    if not private:
        return
    with directory("private", {"admin", "state"}, root) as archive:
        with directory("admin", {"control.json", "admin.lock"}, archive) as admin:
            control = read(admin, "control.json", 4096)
            lock = read(admin, "admin.lock")
        with directory("state", {"registry.db"}, archive) as state:
            db = read(state, "registry.db", 4 * 1024 * 1024)
    same(
        hashes,
        {
            "admin/control.json": digest(control),
            "admin/admin.lock": digest(lock),
            "state/registry.db": digest(db),
        },
        "Archive digest mismatch",
    )
    require(db.startswith(b"SQLite format 3\x00"), "Invalid registry header")
    data = decode(control)
    require(
        set(data) == {"database", "current", "pending", "enabled", "enable_id"}
        and isinstance(data["database"], str)
        and data["database"].endswith("/private/state/registry.db")
        and str(UUID(data["enable_id"])) == data["enable_id"],
        "Unexpected archived control",
    )
    require(data["enabled"] is False and data["pending"] is None, "Old registry not stopped")
    same(data["current"], old, "Old control pin mismatch")
    check_legacy_pin(db, old)


def lifecycle(mission, pin, recovery):
    base = {"executor": SIM}
    yield (
        "mission_started",
        {
            **base,
            "system_address": "memory://nightjar",
            "simulation_only": True,
            "installation_id": pin["installation_id"],
            "key_id": pin["key_id"],
            "installation_purpose": SIM,
            "description": mission.description,
            "mission_sha256": mission_sha256(mission),
            "policy_sha256": policy_sha256(PolicyLimits()),
        },
    )
    home = {
        "bound": HOME,
        "live": HOME,
        "frame_id": "home_ned_v1",
        "home_sha256": sha256_hex(HOME),
        "within_tolerance": True,
    }
    yield "home_check", {**home, "phase": "pre_arm"}
    for number, action in enumerate(mission.actions, 1):
        fields = {**base, "sequence": number}
        yield "action_started", {**fields, "action": action.model_dump(mode="json")}
        if number == 1:
            yield "home_check", {**home, "phase": "post_arm"}
            if recovery:
                error = (
                    "Reservation no longer usable"
                    if recovery == "disarm_accepted"
                    else "Injected model acknowledgement loss"
                )
                yield (
                    "mission_failed",
                    {
                        **base,
                        "error": error,
                        "recovery_status": recovery,
                        "recovery_error_type": None,
                    },
                )
                return
        yield "action_completed", {**fields, "action_type": action.type.value}
    yield "mission_completed", base


def check_log(raw, mission, expected):
    chain = verify_audit(io.BytesIO(raw))
    events = list(expected)
    require(chain.records == len(events), "Wrong audit length")
    previous = None
    for line, (event, details) in zip(raw.splitlines(), events, strict=True):
        record = decode(line)
        timestamp = utc_time(record["timestamp_utc"])
        require(previous is None or timestamp >= previous, "Audit time moved backward")
        previous = timestamp
        require(record["mission_id"] == str(mission.mission_id), "Audit mission mismatch")
        require(record["event"] == event, "Unexpected audit event")
        same(record["details"], details, "Unexpected audit details")
    return {"head": chain.head, "records": chain.records}


def model(root, manifest, commit, transport):
    pin, revoked = manifest["pin"], manifest["revoked_pin"]
    pin_fields(pin)
    pin_fields(revoked, revoked=True)
    require(
        pin["installation_id"] == revoked["installation_id"]
        and pin["history_sha256"] != revoked["history_sha256"],
        "Revocation mismatch",
    )
    public = bytes.fromhex(manifest["public_key_hex"])
    require(digest(public) == pin["key_id"], "Key fingerprint mismatch")
    key = Ed25519PublicKey.from_public_bytes(public)
    deps = manifest["dependencies"]
    require(
        isinstance(deps, dict)
        and set(deps) == {"cryptography", "PyNaCl", "pydantic", "pydantic-core"},
        "Dependencies",
    )
    for version in [manifest["python"], *deps.values()]:
        require(re.fullmatch(r"[0-9][a-zA-Z0-9.+_-]{0,63}", version), "Missing version")
    cases = manifest["scenarios"]
    require(isinstance(cases, list) and len(cases) == len(CASES), "Wrong scenario count")
    hashes, nonces = {}, set()
    first = None
    for case, (name, outcome) in zip(cases, CASES.items(), strict=True):
        code, delta, count, reason, recovery = outcome
        files = {"mission.json", "signed.json"}
        if count:
            files.add("a1b2c3d4-e5f6-7890-abcd-ef1234567890.jsonl")
        if reason:
            files.add("rejections.jsonl")
        with directory(name, files, root) as folder:
            blobs = {f: read(folder, f) for f in files}
        hashes.update({f"{name}/{f}": digest(raw) for f, raw in blobs.items()})
        raw = blobs.pop("mission.json")
        require(digest(raw) == MISSION_FILE, "Unexpected mission fixture")
        mission = Mission.model_validate(decode(raw))
        signed = blobs.pop("signed.json")
        envelope = parse_approval(signed)
        payload = envelope.payload
        verify_signature(payload, envelope.signature_b64, key)
        require(
            payload.executor == ("dry-run" if name == "wrong-executor" else SIM)
            and payload.installation_id == pin["installation_id"]
            and payload.key_id == pin["key_id"]
            and payload.home_sha256 == sha256_hex(HOME)
            and payload.mission_sha256 == mission_sha256(mission)
            and payload.policy_sha256 == policy_sha256(PolicyLimits())
            and payload.expires_at_unix - payload.issued_at_unix == 300,
            "Signed binding mismatch",
        )
        if name == "success":
            first = signed
        if name == "replay":
            require(first == signed, "Replay envelope differs")
        else:
            require(payload.nonce not in nonces, "Unexpected nonce reuse")
            nonces.add(payload.nonce)
        logs = {}
        for filename, data in blobs.items():
            if filename == "rejections.jsonl":
                events = [
                    (
                        "mission_rejected",
                        {
                            "command": "run",
                            "executor": SIM,
                            "exit_code": code,
                            "reason_code": reason,
                            "message": MESSAGES[reason],
                            "mission_sha256": mission_sha256(mission),
                        },
                    )
                ]
            else:
                events = lifecycle(mission, pin, recovery)
            logs[filename] = check_log(data, mission, events)
        expected = {
            "name": name,
            "exit_code": code,
            "nonce_delta": delta,
            "transitions": count,
            "reason": reason,
            "recovery": recovery,
            "logs": logs,
        }
        if name == "stop":
            elapsed = case["stop_seconds"]
            require(type(elapsed) in (float, int) and 0 <= elapsed < 2, "Stop outside limit")
            expected["stop_seconds"] = elapsed
        same(case, expected, "Scenario or audit summary mismatch")
    same(
        manifest,
        {
            "commit": commit,
            "source_changed": False,
            "transport": transport,
            "scope": "in-process model only",
            "pin": pin,
            "revoked_pin": revoked,
            "dependencies": deps,
            "python": manifest["python"],
            "scenarios": cases,
            "public_key_hex": public.hex(),
            "sha256": hashes,
        },
        "Model metadata or file inventory mismatch",
    )


def readiness(report, commit, px4):
    """Check report consistency, without consulting the reviewer's machine."""
    from packaging.specifiers import SpecifierSet

    require(isinstance(px4, str) and re.fullmatch("[0-9a-f]{64}", px4), "Expected PX4 SHA-256")
    checks = report["checks"]
    observed = report["observed"]
    require(
        set(checks)
        == {"python", "checkout", "dependencies", "network", "registry", "audit", "peer", "binary"}
        and all(type(value) is bool for value in checks.values()),
        "Invalid prerequisite results",
    )
    started = datetime.fromisoformat(report["started_utc"])
    require(
        started.utcoffset() is not None and report["started_utc"].endswith("+00:00"), "Expected UTC"
    )
    failed = not all(checks.values())
    same(
        report,
        {
            "format": "nightjar-readiness-v1",
            "scope": "Linux prerequisites only",
            "started_utc": started.isoformat(),
            "commit": commit,
            "px4_sha256": px4,
            "observed": observed,
            "checks": checks,
            "exit_code": int(failed),
        },
        "Readiness metadata or outcome mismatch",
    )
    require(
        set(observed)
        == {
            "python",
            "sqlite",
            "kernel",
            "architecture",
            "origin",
            "head",
            "binary_sha256",
            "interfaces",
            "interface_count",
            "flags",
            "packages",
        },
        "Unexpected observation fields",
    )
    for name in ("python", "sqlite", "kernel", "architecture"):
        value = observed[name]
        require(
            isinstance(value, str) and 0 < len(value) <= 128 and value.isprintable(),
            "Invalid environment",
        )
    for name, size in (("head", 40), ("binary_sha256", 64)):
        value = observed[name]
        require(value is None or re.fullmatch(f"[0-9a-f]{{{size}}}", value), "Invalid identity")
    require(not checks["checkout"] or observed["head"] == commit, "Checkout mismatch")
    require(not checks["binary"] or observed["binary_sha256"] == px4, "Simulator digest mismatch")
    require(
        not checks["python"] or re.fullmatch(r"3[.]1[0-4][.][0-9]+", observed["python"]),
        "Unsupported Python",
    )
    packages = observed["packages"]
    # Record the v1 lab profile independently of the machine doing verification.
    ranges = {
        "pydantic": ">=2.7,<3",
        "cryptography": ">=45,<50",
        "PyNaCl": ">=1.6.2,<2",
        "pycryptodomex": ">=3.24.2,<4",
        "pytest": ">=8,<9",
        "ruff": ">=0.5,<1",
    }
    require(
        isinstance(packages, dict)
        and packages.keys() <= ranges.keys()
        and all(isinstance(v, str) and 0 < len(v) <= 128 for v in packages.values()),
        "Invalid package inventory",
    )
    origin = "src/nightjar/__init__.py"
    require(observed["origin"] in (None, origin), "Invalid import origin")
    if checks["dependencies"]:
        require(
            observed["origin"] == origin
            and packages.keys() == ranges.keys()
            and all(packages[name] in SpecifierSet(spec) for name, spec in ranges.items()),
            "Dependency mismatch",
        )
    flags = observed["flags"]
    names = observed["interfaces"]
    count = observed["interface_count"]
    require(
        isinstance(names, list)
        and all(isinstance(n, str) and n.isprintable() and 0 < len(n) <= 15 for n in names)
        and (
            (count is None and not names)
            or (type(count) is int and count >= 0 and min(count, 64) == len(names))
        )
        and (flags is None or (type(flags) is int and 0 <= flags <= 65535 and names == ["lo"])),
        "Invalid interface observations",
    )
    if checks["network"]:
        require(names == ["lo"] and flags is not None and flags & 9 == 9, "Loopback mismatch")
    return 4 if failed else 0


def verify(path, kind, commit, sha256, px4=None):
    require(os.name == "posix", "POSIX required")
    require(re.fullmatch("[0-9a-f]{40}", commit), "Expected full Git commit")
    require(re.fullmatch("[0-9a-f]{64}", sha256), "Expected SHA-256")
    require(kind == "readiness" or px4 is None, "Unexpected simulator digest")
    if kind == "readiness":
        index, entries = "readiness.json", set()
    elif kind in ("direct", "socket"):
        index, entries = "manifest.json", set(CASES)
    else:
        require(kind in ("migration", "report-only"), "Unknown evidence kind")
        index, entries = "report.json", {"private"} if kind == "migration" else set()
    with directory(path, entries | {index}) as root:
        raw = read(root, index)
        require(digest(raw) == sha256, "Trusted digest mismatch")
        report = decode(raw)
        if kind == "readiness":
            return readiness(report, commit, px4)
        revision = "commit" if index == "manifest.json" else "destination_commit"
        require(report[revision] == commit, "Candidate commit mismatch")
        if index == "manifest.json":
            require(report["transport"] == kind, "Transport mismatch")
            model(root, report, commit, kind)
        else:
            migration(root, report, commit, kind == "migration")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "kind", choices=("direct", "socket", "migration", "report-only", "readiness")
    )
    parser.add_argument("directory", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--px4-sha256")
    args = parser.parse_args(argv)
    try:
        result = verify(args.directory, args.kind, args.commit, args.sha256, args.px4_sha256)
    except Rejected as exc:
        print(f"Rejected: {exc}", file=sys.stderr)
        return 1
    except (
        OSError,
        ImportError,
        sqlite3.Error,
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        RecursionError,
        AttributeError,
    ):
        print("Rejected: malformed, unsafe or unreadable evidence", file=sys.stderr)
        return 1
    if args.kind == "readiness":
        print(
            "Consistent record of FAILED prerequisites."
            if result
            else "Automated prerequisites passed as recorded."
        )
        print("Host isolation unverified. No PX4 acceptance or human sign-off.")
        return result
    if args.kind == "report-only":
        print(f"Migration report consistent for {args.commit}. Private archive NOT checked.")
    else:
        print(f"Consistent {args.kind} bundle for {args.commit}")
    print("Synthetic evidence only. No PX4 acceptance or human sign-off.")
    return 3 if args.kind == "report-only" else 0


if __name__ == "__main__":
    raise SystemExit(main())
