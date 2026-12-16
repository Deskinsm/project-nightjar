"""Offline diagnostics for a trusted Nightjar lab checkout. Never start PX4."""

import argparse
import hashlib
import os
import re
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
from contextlib import ExitStack, closing
from importlib import metadata, util
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 512 * 1024 * 1024


def checkout_matches(revision):
    def git(*args):
        return subprocess.run(
            ["git", "--no-optional-locks", "--no-replace-objects", *args],
            cwd=ROOT,
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout.strip()

    head = git("rev-parse", "HEAD")
    print("      HEAD", ascii(head.decode()))
    return (
        bool(re.fullmatch("[0-9a-f]{40}", revision))
        and git("rev-parse", "--show-toplevel") == os.fsencode(ROOT)
        and head == revision.encode()
        and not git("status", "--porcelain", "--untracked-files=all")
    )


def dependencies_match():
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
        return False
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    for item in project["dependencies"] + project["optional-dependencies"]["dev"]:
        req = Requirement(item)
        installed = metadata.version(req.name)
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


def loopback_only():
    # A bind-mounted sysfs can describe a different network namespace.
    interfaces = socket.if_nameindex()
    print("      Kernel interfaces", ascii(interfaces))
    if len(interfaces) != 1 or interfaces[0][1] != "lo":
        return False
    flags = loopback_flags()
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


def binary_matches(path, expected):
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
        print("      SHA-256", digest.hexdigest())
        return (
            os.path.samestat(before, after)
            and before.st_ctime_ns == after.st_ctime_ns
            and not handle.read(1)
            and digest.hexdigest() == expected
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
    args = parser.parse_args(argv)
    print("External dispatch disabled. Manual isolation review and PX4 acceptance still required.")
    if sys.platform != "linux":
        print("FAIL  Linux required")
        return 1
    print("      Python", sys.version.split()[0], "SQLite", sqlite3.sqlite_version)
    checks = [
        (
            "Python 3.10–3.14 virtual environment",
            lambda: (3, 10) <= sys.version_info[:2] <= (3, 14) and sys.prefix != sys.base_prefix,
        ),
        ("Clean checkout at trusted revision", lambda: checkout_matches(args.revision)),
        ("Local Nightjar import and core/dev package versions", dependencies_match),
        (
            "Active loopback only in process network namespace (host isolation unverified)",
            loopback_only,
        ),
        (
            "Registry directories, locking and SQLite",
            lambda: registry_storage(args.admin_dir, args.state_dir),
        ),
        ("Audit directory, locking and SQLite", audit_storage),
        ("Private Unix socket and peer UID checks in both directions", local_socket),
        (
            "Executable file matches trusted PX4 digest",
            lambda: binary_matches(args.px4_binary, args.px4_sha256),
        ),
    ]
    failed = False
    for label, check in checks:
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
        failed |= not passed
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
