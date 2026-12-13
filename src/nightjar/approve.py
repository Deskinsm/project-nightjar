"""Human review and offline signing. No enrollment, reservation or dispatch."""

from __future__ import annotations

import base64
import getpass
import json
import os
import re
import stat
import sys
import time
import warnings
from argparse import Namespace
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_der_private_key

from nightjar.approval import approval_signing_bytes, build_approval_payload
from nightjar.home import HomeSnapshot
from nightjar.key_registry import fingerprint
from nightjar.keygen import _check_profile, _parent, _private_parent, _write
from nightjar.models import HoldAction, LandAction, Mission, TakeoffAction
from nightjar.policy import PolicyDecision, PolicyEngine, PolicyLimits
from nightjar.registry_approval import (
    MAVSDK_RESERVE_SECONDS,
    EnvelopeV2,
    PayloadV2,
    inspect_signature,
    unique_fields,
)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path: Path, *, parent: int | None = None) -> tuple[bytes, tuple[int, ...]]:
    private = parent is not None
    fd = os.open(
        path.name if private else path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
    )
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError
        if private and (
            info.st_uid != os.geteuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError
        limit = 4096 if private else 65536
        data = source.read(limit + 1)
        if len(data) > limit or _identity(os.fstat(fd)) != _identity(info):
            raise ValueError
        return data, _identity(info)


def _json(data: bytes) -> dict:
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)


def _unlock(pem: bytes, expected: str) -> Ed25519PrivateKey:
    lines = pem.splitlines()
    if (
        lines[0] != b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
        or lines[-1] != b"-----END ENCRYPTED PRIVATE KEY-----"
    ):
        raise ValueError
    der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    # Bound KDF cost before decryption and decrypt exactly the inspected DER.
    _check_profile(der)
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass("Approver key passphrase: ").encode("utf-8")
    key = load_der_private_key(der, password)
    if not isinstance(key, Ed25519PrivateKey) or fingerprint(key.public_key()) != expected:
        raise ValueError
    return key


def _capture_summary(value: str, now: datetime) -> str:
    """Display metadata only. Never echo a raw snapshot field to the terminal."""
    unavailable = "unknown (missing timezone or invalid timestamp)"
    if not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:[.][0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
        value,
    ):
        return unavailable
    try:
        captured = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return unavailable
    age = now - captured
    if age.days < 0:
        label = "WARNING: future timestamp"
    else:
        label = f"age at review {age.days}d {age.seconds // 3600}h {age.seconds // 60 % 60}m {age.seconds % 60}s"
    return f"{captured.isoformat()}  |  {label}"


def _review(
    mission: Mission,
    limits: PolicyLimits,
    decision: PolicyDecision,
    p: PayloadV2,
    home: HomeSnapshot,
) -> str:
    ttl = p.expires_at_unix - p.issued_at_unix
    lines = [
        "NIGHTJAR  |  OFFLINE SIMULATION REVIEW  |  NO DISPATCH",
        f"Mission ID    {mission.mission_id}",
        f"Untrusted proposal text  {json.dumps(mission.description, ensure_ascii=True)}",
        "",
        f"Executor      {p.executor}",
        "Normalized actions",
    ]
    for i, action in enumerate(mission.actions, 1):
        fields = action.model_dump(mode="json")
        name = fields.pop("type")
        params = "  ".join(f"{k}={v}" for k, v in fields.items())
        lines.append(f"  {i:02}  {name}  {params}".rstrip())
    lines.extend(
        [
            "",
            "Policy passed  |  used / allowed",
            f"Actions       {len(mission.actions)} / {limits.max_mission_actions}",
            f"Hold time     {decision.total_hold_seconds} / {limits.max_total_hold_seconds} s",
            f"Travel        {decision.total_horizontal_distance_m} / {limits.max_total_horizontal_distance_m} m",
            f"Goto count    {decision.goto_actions} / {limits.max_goto_actions}",
            f"Limits        altitude {limits.max_altitude_m} m, radius {limits.max_distance_from_home_m} m, each hold {limits.max_hold_seconds} s",
            f"Home bounds   horizontal {limits.home_horizontal_tolerance_m} m, vertical {limits.home_vertical_tolerance_m} m",
            f"Home frame    {p.frame_id} (telemetry snapshot, no live check)",
            "Snapshot time (unsigned, unverified)",
            _capture_summary(home.captured_at, datetime.now(timezone.utc)),
            f"Home          lat {p.home_latitude_e7 / 1e7:.7f} deg, lon {p.home_longitude_e7 / 1e7:.7f} deg, altitude {p.home_altitude_mm / 1000:.3f} m",
            "",
            f"Mission SHA256  {p.mission_sha256}",
            f"Policy SHA256   {p.policy_sha256}",
            f"Home SHA256     {p.home_sha256}",
            f"Installation    {p.installation_id}",
            f"Key ID          {p.key_id}",
            f"Format          {p.approval_version}",
            f"Lifetime        {ttl} s from signing",
        ]
    )
    if p.executor == "mavsdk-sim":
        lines.append("In-process model only. Use a dedicated simulation installation. No PX4.")
        lines.append(
            f"Reserve in less than {ttl - MAVSDK_RESERVE_SECONDS} s after signing. More than {MAVSDK_RESERVE_SECONDS} s must remain."
        )
    return "\n".join(lines) + "\n"


def _confirm(review: str) -> bool:
    import termios

    # Display and read on the controlling terminal, outside shell redirection.
    with open("/dev/tty", "r+b", buffering=0) as tty:
        if not termios.tcgetattr(tty)[3] & termios.ICANON:
            return False
        data = review.encode("ascii")
        if tty.write(data) != len(data):
            return False
        termios.tcflush(tty, termios.TCIFLUSH)
        prompt = b"Type APPROVE to sign this simulation proposal, or press Enter to cancel: "
        return tty.write(prompt) == len(prompt) and tty.readline(32) == b"APPROVE\n"


def _issue(args: Namespace, stack: ExitStack) -> None:
    output = _parent(stack, args.output)
    key_parent = _private_parent(stack, args.private_key)
    mission_data, mission_stat = _read(args.mission)
    home_data, home_stat = _read(args.home)
    proposal = _json(mission_data)
    if "mission_id" not in proposal:
        raise ValueError
    mission = Mission.model_validate(proposal)
    snapshot = _json(home_data)
    if "source" not in snapshot:
        raise ValueError
    home = HomeSnapshot.model_validate(snapshot, strict=True)
    if not (-90 <= home.latitude_deg <= 90 and -180 <= home.longitude_deg <= 180):
        raise ValueError
    limits = PolicyLimits()
    decision = PolicyEngine(limits).evaluate(mission)
    if not decision.approved:
        raise Refusal("Policy rejected the mission.")
    if args.executor == "mavsdk-sim" and any(
        not isinstance(a, (TakeoffAction, HoldAction, LandAction)) for a in mission.actions
    ):
        raise Refusal("MAVSDK simulation supports only takeoff, hold and land.")
    draft = PayloadV2(
        **build_approval_payload(
            mission=mission,
            limits=limits,
            executor=args.executor,
            home=home,
            ttl_seconds=args.ttl_seconds,
            now_unix=0,
        ).model_dump(),
        installation_id=args.installation_id,
        key_id=args.key_id,
        approval_version="nightjar-approval-v2",
    )
    pem, key_stat = _read(args.private_key, parent=key_parent)
    try:
        key = _unlock(pem, draft.key_id)
    except (TypeError, ValueError, IndexError, getpass.GetPassWarning) as exc:
        raise Refusal("Cannot unlock or verify the expected signing key.") from exc
    if not _confirm(_review(mission, limits, decision, draft, home)):
        raise Refusal("Review cancelled.")
    for path, before in [
        (args.mission, mission_stat),
        (args.home, home_stat),
        (args.private_key, key_stat),
    ]:
        if _identity(path.lstat()) != before:
            raise Refusal("Input changed. Restart review.")
    # Recheck private directory permissions and identity after the human delay.
    for path, fd in ((args.output, output), (args.private_key, key_parent)):
        if not os.path.samestat(os.fstat(fd), os.fstat(_private_parent(stack, path))):
            raise Refusal("Directory changed. Restart review.")
    issued = int(time.time())
    payload = PayloadV2(
        **{
            **draft.model_dump(),
            "issued_at_unix": issued,
            "expires_at_unix": issued + draft.expires_at_unix - draft.issued_at_unix,
        }
    )
    signature = key.sign(approval_signing_bytes(payload))
    envelope = EnvelopeV2(
        payload=payload, signature_b64=base64.b64encode(signature).decode("ascii")
    )
    data = envelope.model_dump_json().encode() + b"\n"
    inspect_signature(data, key.public_key())
    try:
        _write(output, args.output.name, data)
        os.fsync(output)
    except (OSError, ValueError, KeyboardInterrupt) as exc:
        raise Refusal("Output failed. Treat any new file as a potentially valid approval.") from exc
    deadline = payload.expires_at_unix - (
        MAVSDK_RESERVE_SECONDS if payload.executor == "mavsdk-sim" else 0
    )
    print("Signed for simulation review. Supervised dry run or in-process simulation only.")
    print("Reserve before", datetime.fromtimestamp(deadline, timezone.utc).isoformat())
    print("Expires at", datetime.fromtimestamp(payload.expires_at_unix, timezone.utc).isoformat())


class Refusal(ValueError):
    """Fixed human-readable messages without input data."""


def run_approve(args: Namespace) -> int:
    if os.name != "posix" or not sys.stdin.isatty():
        print("Approval requires a private POSIX terminal.", file=sys.stderr)
        return 2
    minimum = MAVSDK_RESERVE_SECONDS + 20 if args.executor == "mavsdk-sim" else 1
    if not minimum <= args.ttl_seconds <= 300:
        print(f"Lifetime must be {minimum} to 300 seconds.", file=sys.stderr)
        return 2
    try:
        with ExitStack() as stack:
            _issue(args, stack)
    except Refusal as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except ImportError:
        print("Install the keygen extra to enable signing.", file=sys.stderr)
        return 2
    except (Exception, KeyboardInterrupt):  # noqa: BLE001
        print(
            "Approval failed. Check inputs, key, passphrase and destination. Quarantine any partial output.",
            file=sys.stderr,
        )
        return 2
    return 0
