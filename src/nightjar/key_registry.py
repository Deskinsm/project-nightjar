"""Offline administration of a fresh, isolated simulation registry.

Only the administrator writes control files. No command dispatch or signing.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import tempfile
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

from nightjar.key_validation import valid_ed25519_point
from nightjar.locking import lock_exclusive
from nightjar.replay import CONSUMED_APPROVALS_SQL
from nightjar.security import canonical_json_bytes

_HEX = r"^[0-9a-f]{64}$"


class RegistryError(ValueError):
    """The requested transition or registry state cannot be trusted."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


Purpose = Literal["dry-run", "mavsdk-sim"]


class Pin(_Model):
    purpose: Purpose
    installation_id: UUID
    generation: int = Field(ge=1)
    key_id: str | None = Field(pattern=_HEX)
    history_sha256: str = Field(pattern=_HEX)


class _Intent(_Model):
    target: Pin
    operator: str
    changed_utc: str
    public_hex: str | None = Field(pattern=_HEX)


class _Control(_Model):
    database: str
    enabled: bool
    current: Pin
    pending: _Intent | None = None
    enable_id: UUID | None = None

    def encoded(self) -> bytes:
        # Keep the canonical encoding of controls written before Phase 4A.
        excluded = {"enable_id"} if self.enable_id is None else set()
        return self.model_dump_json(exclude=excluded).encode()


def fingerprint(key: Ed25519PublicKey) -> str:
    if not isinstance(key, Ed25519PublicKey):
        raise RegistryError("Expected an Ed25519 public key")
    return _validated_id(key.public_bytes_raw())


def _validated_id(raw: bytes) -> str:
    if not valid_ed25519_point(raw):
        raise RegistryError("Invalid Ed25519 public point")
    return hashlib.sha256(raw).hexdigest()


def _confirm(key: Ed25519PublicKey, confirmed: str) -> bytes:
    if fingerprint(key) != confirmed:
        raise RegistryError("Fingerprint mismatch")
    return key.public_bytes_raw()


def _private(path: Path, *, directory: bool = False) -> None:
    if os.name != "posix":
        raise RegistryError("Administrator ACL verification unavailable")
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RegistryError("Unsafe administrator path")
    if not directory and info.st_nlink != 1:
        raise RegistryError("Expected a single-link regular file")


@contextmanager
def _admin_lock(path: Path) -> Iterator[None]:
    with path.open("a+b") as handle:
        handle.seek(0)
        lock_exclusive(handle.fileno(), timeout=1, message="Registry administrator busy")
        yield


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(path: Path, control: _Control) -> None:
    data = control.encoded()
    if len(data) > 4096:
        raise RegistryError("Oversized control file")
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temp = Path(output.name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
        _sync_directory(path.parent)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def _configure(db: sqlite3.Connection, provision: bool) -> None:
    pragma = "PRAGMA journal_mode=WAL" if provision else "PRAGMA journal_mode"
    if db.execute(pragma).fetchone() != ("wal",):
        raise RegistryError("WAL required")
    db.execute("PRAGMA synchronous=FULL")
    if db.execute("PRAGMA synchronous").fetchone() != (2,):
        raise RegistryError("FULL synchronization required")
    db.execute("PRAGMA trusted_schema=OFF")


@contextmanager
def _connection(path: Path, *, provision: bool = False) -> Iterator[sqlite3.Connection]:
    if path.resolve() != path or not path.is_file() or path.stat().st_nlink != 1:
        raise RegistryError("Registry missing or unsafe")
    options = {}
    if hasattr(sqlite3, "LEGACY_TRANSACTION_CONTROL"):
        options["autocommit"] = sqlite3.LEGACY_TRANSACTION_CONTROL
    with closing(
        sqlite3.connect(
            path.as_uri() + "?mode=rw", uri=True, timeout=1, isolation_level=None, **options
        )
    ) as db:
        _configure(db, provision)
        yield db


@contextmanager
def _transaction(path: Path, *, provision: bool = False) -> Iterator[sqlite3.Connection]:
    with _connection(path, provision=provision) as db, _immediate(db):
        yield db


@contextmanager
def _immediate(db: sqlite3.Connection) -> Iterator[None]:
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


# Every enrollment is unique forever. The last event determines the single
# active key. A revocation has no new key. Status needs no mutable second table.
_HISTORY = """CREATE TABLE key_changes (
    generation INTEGER PRIMARY KEY,
    installation TEXT NOT NULL,
    operation TEXT NOT NULL,
    old_id TEXT,
    new_id TEXT UNIQUE,
    public_key BLOB,
    operator TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK(purpose IN ('dry-run', 'mavsdk-sim')),
    changed_utc TEXT NOT NULL
)"""


def _event(
    previous: Pin | None,
    raw: bytes | None,
    operator: str,
    *,
    purpose: Purpose | None = None,
    timestamp: str | None = None,
) -> tuple:
    if not operator.strip() or len(operator) > 128 or not operator.isprintable():
        raise RegistryError("Invalid operator reference")
    if previous:
        purpose = previous.purpose
    if purpose not in ("dry-run", "mavsdk-sim"):
        raise RegistryError("Invalid installation purpose")
    old = previous.key_id if previous else None
    new = _validated_id(raw) if raw is not None else None
    operation = "revoke" if raw is None else ("rotate" if old else "enroll")
    return (
        previous.generation + 1 if previous else 1,
        str(previous.installation_id if previous else uuid4()),
        operation,
        old,
        new,
        raw,
        operator,
        purpose,
        timestamp or datetime.now(timezone.utc).isoformat(),
    )


def _advance(previous: Pin | None, row: tuple) -> Pin:
    if len(row) != 9:
        raise RegistryError("Missing installation purpose. Provision a new registry.")
    generation, installation, _, _, key_id, raw, *rest = row
    purpose = row[7]
    if previous and (purpose != previous.purpose or installation != str(previous.installation_id)):
        raise RegistryError("Installation identity or purpose changed")
    if (raw is None) != (key_id is None) or (raw is not None and _validated_id(raw) != key_id):
        raise RegistryError("Stored public key mismatch")
    digest = hashlib.sha256()
    if previous:
        digest.update(bytes.fromhex(previous.history_sha256))
    digest.update(canonical_json_bytes([*row[:5], raw.hex() if raw is not None else None, *rest]))
    return Pin(
        installation_id=UUID(installation),
        purpose=purpose,
        generation=generation,
        key_id=key_id,
        history_sha256=digest.hexdigest(),
    )


def _read(db: sqlite3.Connection) -> Pin:
    pin = None
    for row in db.execute("SELECT * FROM key_changes ORDER BY generation"):
        pin = _advance(pin, row)
    if pin is None:
        raise RegistryError("Empty registry")
    return pin


def _insert(db: sqlite3.Connection, row: tuple, intended: Pin) -> None:
    db.execute("INSERT INTO key_changes VALUES(?,?,?,?,?,?,?,?,?)", row)
    if _read(db) != intended:
        raise RegistryError("Unexpected transition")


class OfflineRegistry:
    """Administrator API. Call only with workers drained and the launcher disabled."""

    def __init__(self, admin_dir: Path, database: Path):
        if (
            not admin_dir.is_absolute()
            or not database.is_absolute()
            or admin_dir.resolve() != admin_dir
            or ".." in database.parts
        ):
            raise RegistryError("Use absolute, canonical paths")
        if database.is_relative_to(admin_dir) or admin_dir.is_relative_to(database.parent):
            raise RegistryError("Keep state outside the administrator directory")
        self.control = admin_dir / "control.json"
        self.database = database

    @contextmanager
    def _locked(self):
        if self.control.parent.resolve() != self.control.parent:
            raise RegistryError("Registry path changed")
        _private(self.control.parent, directory=True)
        # Directory ownership alone is insufficient if a different account
        # can rename an ancestor. Sticky directories such as /tmp protect
        # entries owned by this administrator or root.
        for parent in self.control.parent.parents:
            info = parent.stat()
            if info.st_uid not in (0, os.geteuid()) or (
                info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
            ):
                raise RegistryError("Unsafe administrator ancestor")
        lock = self.control.with_name("admin.lock")
        if lock.is_symlink() or (
            lock.exists() and (not lock.is_file() or lock.stat().st_nlink != 1)
        ):
            raise RegistryError("Unsafe lock")
        with _admin_lock(lock):
            yield

    def _load(self) -> _Control:
        _private(self.control)
        with self.control.open("rb") as f:
            data = f.read(4097)
        if len(data) > 4096:
            raise RegistryError("Oversized control file")
        try:
            control = _Control.model_validate_json(data)
        except ValueError as exc:
            raise RegistryError("Invalid or pre-purpose control file") from exc
        if control.enabled and (control.pending or not control.current.key_id):
            raise RegistryError("Inconsistent control state")
        if control.encoded() != data or control.database != str(self.database):
            raise RegistryError("Invalid control file or database path")
        return control

    def _verify(self, expected: Pin) -> None:
        with _transaction(self.database) as db:
            if _read(db) != expected:
                raise RegistryError("Independent pin mismatch")

    def provision(
        self, key: Ed25519PublicKey, *, purpose: Purpose, confirmed: str, operator: str
    ) -> Pin:
        row = _event(None, _confirm(key, confirmed), operator, purpose=purpose)
        pin = _advance(None, row)
        with self._locked():
            if self.control.exists() or self.control.is_symlink():
                raise RegistryError("Already provisioned")
            if self.database.resolve() != self.database:
                raise RegistryError("Registry path changed")
            _private(self.database.parent, directory=True)
            for suffix in ("-wal", "-shm", "-journal"):
                if os.path.lexists(str(self.database) + suffix):
                    raise RegistryError("Existing SQLite sidecar")
            os.close(os.open(self.database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            with _transaction(self.database, provision=True) as db:
                db.execute(CONSUMED_APPROVALS_SQL)
                db.execute("ALTER TABLE consumed_approvals ADD COLUMN key_id TEXT")
                db.execute(_HISTORY)
                _insert(db, row, pin)
            _sync_directory(self.database.parent)
            self._verify(pin)
            _publish(
                self.control, _Control(database=str(self.database), enabled=False, current=pin)
            )
            return pin

    def inspect(self, *, require_enabled: bool = False) -> Pin:
        with self._locked():
            state = self._load()
            if state.pending or (
                require_enabled and (not state.enabled or not state.current.key_id)
            ):
                raise RegistryError("Pending change or stopped registry")
            self._verify(state.current)
            return state.current

    @contextmanager
    def enabled_session(self) -> Iterator[tuple[Pin, UUID]]:
        """Keep cooperating registry writers out through one in-memory decision.

        Finish all SQLite work before yielding. The caller must not perform
        blocking I/O or wait for a worker inside this context.
        """
        with self._locked():
            state = self._load()
            if not state.enabled or state.enable_id is None:
                raise RegistryError("Fresh registry enable required")
            self._verify(state.current)
            yield state.current, state.enable_id

    def rotate(self, expected: Pin, key: Ed25519PublicKey, *, confirmed: str, operator: str) -> Pin:
        return self._change(expected, _confirm(key, confirmed), operator)

    def revoke(self, expected: Pin, *, operator: str) -> Pin:
        if not expected.key_id:
            raise RegistryError("No active key")
        try:
            return self._change(expected, None, operator)
        except sqlite3.Error as exc:
            raise RegistryError(
                "Revocation unconfirmed. Inspect pending state before recovery."
            ) from exc

    def _change(self, expected: Pin, raw: bytes | None, operator: str) -> Pin:
        row = _event(expected, raw, operator)
        intended = _advance(expected, row)
        with self._locked():
            state = self._load()
            if state.pending or state.current != expected:
                raise RegistryError("Stale or pending change")
            intent = _Intent(
                target=intended,
                operator=operator,
                changed_utc=row[-1],
                public_hex=raw.hex() if raw else None,
            )
            stopped = state.model_copy(update={"enabled": False, "pending": intent})
            # Emergency revocation must survive even an unavailable database.
            if raw is None:
                _publish(self.control, stopped)
            with _transaction(self.database) as db:
                if _read(db) != expected:
                    raise RegistryError("Independent pin mismatch")
                if raw is not None:
                    # A planned replacement needs a unique new key before
                    # publishing an irreversible roll-forward intent.
                    if db.execute(
                        "SELECT 1 FROM key_changes WHERE new_id=?", (intended.key_id,)
                    ).fetchone():
                        raise RegistryError("Key previously enrolled")
                    _publish(self.control, stopped)
                _insert(db, row, intended)
            self._verify(intended)
            _publish(
                self.control, _Control(database=state.database, enabled=False, current=intended)
            )
            return intended

    def pending(self) -> Pin | None:
        """Read the administrator's intended result independently of SQLite."""
        with self._locked():
            intent = self._load().pending
            return intent.target if intent else None

    def reconcile(self, expected: Pin) -> None:
        """Finish the exact interrupted change, never re-enable the old key."""
        with self._locked():
            state = self._load()
            intent = state.pending
            if not intent or expected != intent.target:
                raise RegistryError("No matching pending change")
            raw = bytes.fromhex(intent.public_hex) if intent.public_hex else None
            row = _event(state.current, raw, intent.operator, timestamp=intent.changed_utc)
            if _advance(state.current, row) != expected:
                raise RegistryError("Invalid pending change")
            with _transaction(self.database) as db:
                actual = _read(db)
                if actual == state.current:
                    _insert(db, row, expected)
                elif actual != expected:
                    raise RegistryError("Independent pin mismatch")
            self._verify(expected)
            _publish(
                self.control, _Control(database=state.database, enabled=False, current=expected)
            )

    def stop(self) -> None:
        """Disable offline without SQLite. Requires a valid control file and lock.

        This is not the supervisor stop. A failed call cannot confirm a stop.
        """
        with self._locked():
            state = self._load()
            _publish(self.control, state.model_copy(update={"enabled": False}))

    def enable(self, expected: Pin) -> None:
        with self._locked():
            state = self._load()
            if state.pending or state.current != expected or not expected.key_id:
                raise RegistryError("Cannot enable")
            self._verify(expected)
            _publish(self.control, state.model_copy(update={"enabled": True, "enable_id": uuid4()}))
