"""Registry-backed v2 verification and nonce reservation. No dispatch."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from time import time
from typing import Literal
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ConfigDict, Field, model_validator

from nightjar.approval import (
    ApprovalError,
    ApprovalPayload,
    SignedApproval,
    verify_approval,
    verify_signature,
)
from nightjar.authorization import ApprovalPolicyError
from nightjar.home import FRAME_ID, SOURCE_TELEMETRY
from nightjar.key_registry import (
    OfflineRegistry,
    Pin,
    RegistryError,
    _connection,
    _immediate,
    _read,
    _transaction,
    fingerprint,
)
from nightjar.models import Mission
from nightjar.policy import PolicyEngine, PolicyLimits
from nightjar.replay import ApprovalReplayError
from nightjar.security import sha256_hex

MAVSDK_RESERVE_SECONDS = 100


class PayloadV2(ApprovalPayload):
    model_config = ConfigDict(strict=True)
    approval_version: Literal["nightjar-approval-v2"]
    installation_id: str = Field(min_length=36, max_length=36)
    key_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    executor: Literal["dry-run", "mavsdk-sim"]

    @model_validator(mode="after")
    def check_bindings(self) -> PayloadV2:
        if str(UUID(self.installation_id)) != self.installation_id:
            raise ValueError("Noncanonical installation")
        home = {
            "latitude_e7": self.home_latitude_e7,
            "longitude_e7": self.home_longitude_e7,
            "altitude_mm": self.home_altitude_mm,
            "source": SOURCE_TELEMETRY,
        }
        if self.frame_id != FRAME_ID or sha256_hex(home) != self.home_sha256:
            raise ValueError("Inconsistent home binding")
        return self


class EnvelopeV2(SignedApproval):
    model_config = ConfigDict(strict=True)
    payload: PayloadV2


class _HistoricalPayload(PayloadV2):
    """Previous v2 name, accepted only for read-only signature inspection."""

    executor: Literal["mavsdk"]


class _ArchiveEnvelope(SignedApproval):
    model_config = ConfigDict(strict=True)
    payload: PayloadV2 | _HistoricalPayload


def unique_fields(pairs: list[tuple]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate approval field")
    return result


def _decode(data: bytes) -> dict:
    if not isinstance(data, bytes) or len(data) > 8192:
        raise ApprovalError("Expected at most 8192 bytes of approval JSON")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError) as exc:
        raise ApprovalError("Invalid v2 approval") from exc


def parse_approval(data: bytes) -> EnvelopeV2:
    try:
        return EnvelopeV2.model_validate(_decode(data))
    except (ValueError, RecursionError) as exc:
        raise ApprovalError("Invalid v2 approval") from exc


def inspect_signature(data: bytes, archived_key: Ed25519PublicKey) -> None:
    """Check historical signature and fingerprint only, even for expired or retired keys."""
    try:
        envelope = _ArchiveEnvelope.model_validate(_decode(data))
    except ValueError as exc:
        raise ApprovalError("Invalid archived approval") from exc
    if fingerprint(archived_key) != envelope.payload.key_id:
        raise ApprovalError("Archived key mismatch")
    verify_signature(envelope.payload, envelope.signature_b64, archived_key)


def _active(
    registry: OfflineRegistry,
    db: sqlite3.Connection,
    payload: PayloadV2,
    session: tuple[Pin, UUID] | None = None,
) -> bytes:
    control = registry._load()
    pin = control.current
    if pin.purpose != payload.executor:
        raise ApprovalError("Installation purpose does not match executor")
    if (
        not control.enabled
        or (session is not None and (pin, control.enable_id) != session)
        or pin.key_id != payload.key_id
        or str(pin.installation_id) != payload.installation_id
        or _read(db) != pin
    ):
        raise RegistryError("Registry stopped or active pin mismatch")
    row = db.execute(
        "SELECT public_key FROM key_changes WHERE generation=? AND new_id=?",
        (pin.generation, payload.key_id),
    ).fetchone()
    if not row or not isinstance(row[0], bytes) or len(row[0]) != 32:
        raise RegistryError("Missing active public key")
    raw = row[0]
    if fingerprint(Ed25519PublicKey.from_public_bytes(raw)) != payload.key_id:
        raise RegistryError("Fingerprint mismatch")
    return raw


def _reserve(db: sqlite3.Connection, payload: PayloadV2) -> None:
    # A trigger could silently remove a reservation despite rowcount == 1.
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger'").fetchone():
        raise RegistryError("Unexpected registry trigger")
    now = time()
    minimum = MAVSDK_RESERVE_SECONDS if payload.executor == "mavsdk-sim" else 0
    if not (payload.issued_at_unix <= now + 30 and payload.expires_at_unix - now > minimum):
        raise ApprovalError("Insufficient remaining lifetime or future issuance")
    result = db.execute(
        """INSERT INTO consumed_approvals
           (nonce, mission_sha256, policy_sha256, executor, expires_at_unix, consumed_at_unix, key_id)
           VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(nonce) DO NOTHING""",
        (
            payload.nonce,
            payload.mission_sha256,
            payload.policy_sha256,
            payload.executor,
            payload.expires_at_unix,
            int(now),
            payload.key_id,
        ),
    )
    if result.rowcount != 1:
        raise ApprovalReplayError("Approval nonce already consumed")


def reserve_approval(
    *,
    registry: OfflineRegistry,
    data: bytes,
    mission: Mission,
    limits: PolicyLimits,
    expected_executor: str,
    session: tuple[Pin, UUID] | None = None,
) -> PayloadV2:
    """Validate against trusted local state and spend once. Never dispatch."""
    envelope = parse_approval(data)
    payload = envelope.payload
    with _connection(registry.database) as db:
        with registry._locked():
            raw = _active(registry, db, payload, session)
        verify_approval(
            envelope=envelope,
            public_key=Ed25519PublicKey.from_public_bytes(raw),
            mission=mission,
            limits=limits,
            expected_executor=expected_executor,
            now_unix=int(time()),
        )
        if not PolicyEngine(limits).evaluate(mission).approved:
            raise ApprovalPolicyError("Signed mission violates policy")

        # Same order as administration. Keep controls stable through COMMIT.
        with registry._locked(), _immediate(db):
            if _active(registry, db, payload, session) != raw:
                raise RegistryError("Active key changed")
            _reserve(db, payload)
    return payload


@contextmanager
def confirmed_reservation(
    registry: OfflineRegistry, payload: PayloadV2, session: tuple[Pin, UUID]
) -> Iterator[tuple[Pin, UUID]]:
    """Recheck a just-committed reservation under registry writer exclusion."""
    with registry._locked():
        with _transaction(registry.database) as db:
            _active(registry, db, payload, session)
            rows = db.execute(
                """SELECT mission_sha256,policy_sha256,executor,expires_at_unix,key_id
                   FROM consumed_approvals WHERE nonce=? LIMIT 2""",
                (payload.nonce,),
            ).fetchall()
            if rows != [
                (
                    payload.mission_sha256,
                    payload.policy_sha256,
                    payload.executor,
                    payload.expires_at_unix,
                    payload.key_id,
                )
            ]:
                raise RegistryError("Reservation mismatch")
        yield session
