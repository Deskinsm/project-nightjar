"""Offline diagnostics for a trusted Nightjar lab checkout. Never start PX4."""

import argparse
import hashlib
import json
import os
import re
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from importlib import metadata, util
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 512 * 1024 * 1024


def checkout_matches(revision, observed=None):
    def git(*args):
        return subprocess.run(
            ["git", "--no-optional-locks", "--no-replace-objects", *args],
            cwd=ROOT,
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout.strip()

    head = git("rev-parse", "HEAD")
    if observed is not None and re.fullmatch(rb"[0-9a-f]{40}", head):
        observed["head"] = head.decode()
    print("      HEAD", ascii(head.decode()))
    return (
        bool(re.fullmatch("[0-9a-f]{40}", revision))
        and git("rev-parse", "--show-toplevel") == os.fsencode(ROOT)
        and head == revision.encode()
        and not git("status", "--porcelain", "--untracked-files=all")
    )


def dependencies_match(observed=None):
    # Both parser dependencies come with the dev test environment.
    from packaging.requirements import Requirement

    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib

    spec = util.find_spec("nightjar")
    if (
        not spec
        or not spec.origin
        or Path(spec.origin).resolve() != ROOT / "src/nightjar/__init__.py"
    ):
        print("      Nightjar origin unavailable or outside checkout")
        return False
    origin = "src/nightjar/__init__.py"
    print("      Nightjar origin", origin)
    if observed is not None:
        observed["origin"] = origin
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    for item in project["dependencies"] + project["optional-dependencies"]["dev"]:
        req = Requirement(item)
        installed = metadata.version(req.name)
        if observed is not None:
            observed["packages"][req.name] = installed
        print("     ", ascii(req.name), ascii(installed))
        if installed not in req.specifier:
            return False
    return True


def loopback_flags():
    import fcntl

    # Linux SIOCGIFFLAGS on an unbound socket in this process's namespace.
    # struct ifreq has a 16-byte name followed by a union starting with short flags.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        reply = fcntl.ioctl(control, 0x8913, struct.pack("16s24x", b"lo"))
    return struct.unpack_from("@H", reply, 16)[0]


def loopback_only(observed=None):
    # A bind-mounted sysfs can describe a different network namespace.
    interfaces = socket.if_nameindex()
    if observed is not None:
        observed["interfaces"] = [
            name if name.isprintable() else "<redacted>" for _, name in interfaces[:64]
        ]
        observed["interface_count"] = len(interfaces)
    print("      Kernel interfaces", ascii(interfaces))
    if len(interfaces) != 1 or interfaces[0][1] != "lo":
        return False
    flags = loopback_flags()
    if observed is not None:
        observed["flags"] = flags
    print("      lo flags", hex(flags))
    required = 0x1 | 0x8  # IFF_UP and IFF_LOOPBACK
    return flags & required == required and socket.if_nameindex() == interfaces


def local_storage(directory):
    import fcntl

    if directory.resolve() != directory:
        return False
    with TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / "probe"
        with path.open("xb") as first, path.open("rb") as second:
            fcntl.flock(first, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                fcntl.flock(second, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                return False
        with closing(sqlite3.connect(Path(tmp) / "probe.db", timeout=0)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            return db.execute("PRAGMA trusted_schema").fetchone() == (0,) and db.execute(
                "PRAGMA journal_mode=WAL"
            ).fetchone() == ("wal",)


def registry_storage(admin, state):
    from nightjar.key_registry import OfflineRegistry, RegistryError

    try:
        OfflineRegistry(admin, state / "registry.sqlite3")
    except RegistryError:
        return False
    for directory in (admin, state):
        info = directory.lstat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            return False
        if not local_storage(directory):
            return False
    return True


def audit_storage():
    from nightjar.audit import default_audit_directory

    return local_storage(default_audit_directory())


def local_socket():
    from nightjar.keygen import _private_parent
    from nightjar.supervised_run import _endpoint, _same_account

    parent = _endpoint().parent
    with ExitStack() as stack:
        _private_parent(stack, parent / "simulation.sock")
        # Eight random characters plus "/probe1" match len("simulation.sock").
        tmp = stack.enter_context(TemporaryDirectory(dir=parent, prefix=""))
        address = str(Path(tmp) / "probe1")
        server = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        server.settimeout(2)
        server.bind(address)
        server.listen(1)
        client = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        client.settimeout(2)
        client.connect(address)
        peer, _ = server.accept()
        with peer:
            return _same_account(peer) and _same_account(client)


def binary_matches(path, expected, observed=None):
    if not re.fullmatch("[0-9a-f]{64}", expected):
        return False
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_BYTES:
        return False
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not os.path.samestat(before, os.fstat(fd)) or not os.access(path, os.X_OK):
            return False
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = handle.read(min(remaining, 1024 * 1024))
            if not chunk:
                return False
            digest.update(chunk)
            remaining -= len(chunk)
        after = path.lstat()
        if observed is not None:
            observed["binary_sha256"] = digest.hexdigest()
        print("      SHA-256", digest.hexdigest())
        return (
            os.path.samestat(before, after)
            and before.st_ctime_ns == after.st_ctime_ns
            and not handle.read(1)
            and digest.hexdigest() == expected
        )


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare_directory(args):
    # Creating the output must never supply a missing prerequisite.
    directory = args.evidence_dir.resolve()
    reserved = [ROOT, args.admin_dir.resolve(), args.state_dir.resolve()]
    if any(directory.is_relative_to(path) or path.is_relative_to(directory) for path in reserved):
        raise ValueError
    try:
        from nightjar.audit import default_audit_directory
        from nightjar.supervised_run import _endpoint
    except ImportError:
        # Still collect a failure if the lab installation is incomplete.
        # Without the runtime paths we cannot safely create the destination early.
        return False
    reserved = [default_audit_directory().resolve(), _endpoint().parent.resolve()]
    if any(directory.is_relative_to(path) or path.is_relative_to(directory) for path in reserved):
        raise ValueError
    args.evidence_dir.mkdir(mode=0o700)
    sync_directory(args.evidence_dir.parent)
    return True


def save_report(directory, report):
    raw = (json.dumps(report, sort_keys=True, allow_nan=False) + "\n").encode()
    if len(raw) > 65536 or directory.resolve().is_relative_to(ROOT):
        raise ValueError
    pending = directory / ".partial"
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    pending.rename(directory / "readiness.json")
    sync_directory(directory)
    print(
        "Reviewer: retain this output separately now. Report SHA-256",
        hashlib.sha256(raw).hexdigest(),
        flush=True,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--revision", required=True, help="trusted Nightjar commit (40 lowercase hex)"
    )
    parser.add_argument("--px4-binary", type=Path, required=True)
    parser.add_argument("--px4-sha256", required=True, help="independently retained binary digest")
    parser.add_argument("--admin-dir", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, help="new directory outside the checkout")
    args = parser.parse_args(argv)
    if args.evidence_dir and not (
        re.fullmatch("[0-9a-f]{40}", args.revision)
        and re.fullmatch("[0-9a-f]{64}", args.px4_sha256)
    ):
        parser.error("Evidence requires full lowercase revision and SHA-256")
    print("External dispatch disabled. Manual isolation review and PX4 acceptance still required.")
    if sys.platform != "linux":
        print("FAIL  Linux required")
        return 1
    if args.evidence_dir:
        try:
            prepared = prepare_directory(args)
        except (OSError, ValueError, KeyError, RuntimeError):
            print(
                "Use a fresh writable evidence directory outside the checkout and trial folders.",
                file=sys.stderr,
            )
            return 1
    print("      Python", sys.version.split()[0], "SQLite", sqlite3.sqlite_version)
    system = os.uname()
    print("      Linux kernel", ascii(system.release), "architecture", ascii(system.machine))
    observed = {
        "python": sys.version.split()[0],
        "sqlite": sqlite3.sqlite_version,
        "kernel": system.release,
        "architecture": system.machine,
        "packages": {},
        "origin": None,
        "head": None,
        "binary_sha256": None,
        "interfaces": [],
        "interface_count": None,
        "flags": None,
    }
    started = datetime.now(timezone.utc).isoformat()
    checks = [
        (
            "python",
            "Python 3.10–3.14 virtual environment",
            lambda: (3, 10) <= sys.version_info[:2] <= (3, 14) and sys.prefix != sys.base_prefix,
        ),
        (
            "checkout",
            "Clean checkout at trusted revision",
            lambda: checkout_matches(args.revision, observed),
        ),
        (
            "dependencies",
            "Local Nightjar import and core/dev package versions",
            lambda: dependencies_match(observed),
        ),
        (
            "network",
            "Active loopback only in process network namespace (host isolation unverified)",
            lambda: loopback_only(observed),
        ),
        (
            "registry",
            "Registry directories, locking and SQLite",
            lambda: registry_storage(args.admin_dir, args.state_dir),
        ),
        ("audit", "Audit directory, locking and SQLite", audit_storage),
        ("peer", "Private Unix socket and peer UID checks in both directions", local_socket),
        (
            "binary",
            "Executable file matches trusted PX4 digest",
            lambda: binary_matches(args.px4_binary, args.px4_sha256, observed),
        ),
    ]
    results = {}
    for name, label, check in checks:
        try:
            passed = check()
        except (
            OSError,
            KeyError,
            ValueError,
            ImportError,
            AttributeError,
            struct.error,
            sqlite3.Error,
            subprocess.SubprocessError,
        ):
            passed = False
        print("PASS  " if passed else "FAIL  ", label, sep="")
        results[name] = bool(passed)
    status = int(not all(results.values()))
    if args.evidence_dir:
        report = {
            "format": "nightjar-readiness-v1",
            "scope": "Linux prerequisites only",
            "started_utc": started,
            "commit": args.revision,
            "px4_sha256": args.px4_sha256,
            "observed": observed,
            "checks": results,
            "exit_code": status,
        }
        try:
            if not prepared:
                args.evidence_dir.mkdir(mode=0o700)
                sync_directory(args.evidence_dir.parent)
            save_report(args.evidence_dir, report)
        except (OSError, ValueError):
            print(
                "Evidence publication unconfirmed. Discard any unpinned report and repeat in a new directory.",
                file=sys.stderr,
            )
            return 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
