"""Rehearse a synthetic registry upgrade without accepting operator state or dispatching."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nightjar.key_registry import OfflineRegistry, RegistryError, fingerprint
from nightjar.mavsdk_executor import SimulationHost
from nightjar.registry_approval import inspect_signature, parse_approval
from nightjar.supervised_run import DryRunHost, parse_mission
from scripts.model_acceptance import ROOT, check_imports, clean_revision, issue, require

# Last main revision before purpose binding (#41). Never accept a caller-selected ref.
LEGACY = "f23986ac6c1b7373b8a4b11c010f4af665ceebec"
SOURCE_SHA256 = "d48df1d806747ac69e753fe5e9c2aea0c1f17297db44b7046c7bf81adbe73dbb"
LEGACY_RUN = """
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd() / 'src'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nightjar.key_registry import OfflineRegistry, fingerprint
from nightjar.supervised_run import DryRunHost
for name, module in tuple(sys.modules.items()):
    if name == 'nightjar' or name.startswith('nightjar.'):
        if not Path(module.__file__).resolve().is_relative_to(Path.cwd() / 'src/nightjar'):
            raise RuntimeError('Unexpected legacy import')
root = Path(sys.argv[1])
reg = OfflineRegistry(root / 'admin', root / 'state/registry.db')
pub = Ed25519PrivateKey.generate().public_key()
pin = reg.provision(pub, confirmed=fingerprint(pub), operator='fixture')
host = DryRunHost(reg)
session = host.publish_stop(host.stop())
reg.enable(pin)
if not session.durable or not host.enable(session, pin) or reg.inspect(require_enabled=True) != pin:
    raise RuntimeError('Legacy enable failed')
stop = host.publish_stop(host.stop())
if not stop.closed or not stop.durable or reg.inspect() != pin:
    raise RuntimeError('Legacy stop failed')
control = json.loads(reg.control.read_bytes())
print(json.dumps({
    "pin": pin.model_dump(mode="json"),
    "closed": stop.closed,
    "durable": stop.durable,
    "enabled": control["enabled"],
}))
"""


def registry(root: Path) -> OfflineRegistry:
    for name in ("admin", "state"):
        (root / name).mkdir(mode=0o700)
    return OfflineRegistry(root / "admin", root / "state/registry.db")


def run_legacy(archive: Path, work: Path) -> dict:
    try:
        raw = subprocess.check_output(
            ["git", "--no-replace-objects", "archive", "--format=tar", LEGACY, "src/nightjar"],
            cwd=ROOT,
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError("Legacy source unavailable. Use a full Git checkout.") from exc
    package = work / "src/nightjar"
    package.mkdir(parents=True)
    digest = hashlib.sha256()
    with tarfile.open(fileobj=io.BytesIO(raw)) as files:
        for member in files:
            path = Path(member.name)
            if member.isfile() and path.parent == Path("src/nightjar") and path.suffix == ".py":
                source = files.extractfile(member).read()
                digest.update(member.name.encode() + hashlib.sha256(source).digest())
                (package / path.name).write_bytes(source)
    require(digest.hexdigest() == SOURCE_SHA256, "Unexpected legacy package contents")
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", LEGACY_RUN, str(archive)],
        cwd=work,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode:
        if b"Unsafe administrator ancestor" in result.stderr:
            raise RuntimeError("Use private storage under trusted parent directories")
        raise RuntimeError("Legacy provisioning or stop failed")
    return json.loads(result.stdout)


def digests(root: Path) -> dict:
    """Check the entire fixed layout before hashing any archived files."""
    layout = {
        root: {"admin", "state"},
        root / "admin": {"control.json", "admin.lock"},
        root / "state": {"registry.db"},
    }
    for directory, expected in layout.items():
        require(stat.S_ISDIR(directory.lstat().st_mode), "Invalid archive directory")
        require({p.name for p in directory.iterdir()} == expected, "Unexpected archive layout")
    hashes = {}
    for name in ("admin/control.json", "admin/admin.lock", "state/registry.db"):
        path = root / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Invalid archive file")
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def check_old(old: OfflineRegistry, pin: dict) -> str:
    control = json.loads(old.control.read_bytes())
    require(
        control["enabled"] is False
        and control["pending"] is None
        and control["current"] == pin
        and "purpose" not in pin,
        "Legacy control mismatch",
    )
    try:
        old.inspect()
    except RegistryError as exc:
        require(str(exc) == "Invalid or pre-purpose control file", "Unexpected registry error")
        return str(exc)
    raise RuntimeError("Unbound installation accepted")


def check_new(new: OfflineRegistry, previous: dict) -> dict:
    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    pin = new.provision(pub, purpose="mavsdk-sim", confirmed=fingerprint(pub), operator="fixture")
    require(
        str(pin.installation_id) != previous["installation_id"]
        and pin.key_id != previous["key_id"]
        and pin.purpose == "mavsdk-sim"
        and new.inspect() == pin,
        "Fresh identity mismatch",
    )
    decisions = {}
    for host, expected in ((DryRunHost(new), False), (SimulationHost(new), True)):
        session = host.publish_stop(host.stop())
        require(session.durable, "Initial stop failed")
        new.enable(pin)
        try:
            require(new.inspect(require_enabled=True) == pin, "Registry not enabled")
            decisions[host.executor] = host.enable(session, pin)
            require(decisions[host.executor] is expected, "Unexpected host decision")
        finally:
            require(host.publish_stop(host.stop()).durable, "Final stop failed")
        require(host.handoffs == 0, "Unexpected handoff")
    mission = parse_mission((ROOT / "missions/mavsdk_simulation_mission.json").read_bytes())
    signed = issue(key, pin, mission, pin.purpose)
    inspect_signature(signed, pub)
    payload = parse_approval(signed).payload
    require(
        payload.installation_id == str(pin.installation_id)
        and payload.executor == pin.purpose
        and payload.key_id == pin.key_id,
        "Approval binding mismatch",
    )
    return {"new_pin": pin.model_dump(mode="json"), "host_enable": decisions}


def collect(output: Path) -> dict:
    require(os.name == "posix", "POSIX required")
    check_imports(ROOT)
    revision = clean_revision(ROOT)
    output = output.absolute()
    require(output.resolve() == output, "Use a canonical output path")
    output.mkdir(mode=0o700, parents=True)
    archive = output / "private"
    archive.mkdir(mode=0o700)
    old = registry(archive)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        legacy = run_legacy(archive, work)
        previous = legacy["pin"]
        stop = {field: legacy[field] for field in ("closed", "durable", "enabled")}
        require(
            stop["closed"] is True and stop["durable"] is True and stop["enabled"] is False,
            "Legacy stop unconfirmed",
        )
        hashes = digests(archive)
        refusal = check_old(old, previous)
        current = check_new(registry(work), previous)
        require(digests(archive) == hashes, "Archived state changed")
    check_imports(ROOT)
    require(clean_revision(ROOT) == revision, "Revision changed during rehearsal")
    report = {
        "scope": "disposable registry rehearsal only",
        "source_commit": LEGACY,
        "destination_commit": revision,
        "old_pin": previous,
        "old_stop": stop,
        "archive_sha256": hashes,
        **current,
        "missing_purpose_error": refusal,
        "new_signature_checked": True,
        "handoffs": 0,
    }
    pending = output / "report.tmp"
    with pending.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    pending.rename(output / "report.json")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    collect(parser.parse_args().output)
    print("Rehearsal passed. Keep private/ offline. Retain the report digest separately.")
