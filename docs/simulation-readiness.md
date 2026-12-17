# Preparing an isolated Linux lab for Nightjar 1.5

**External dispatch stays disabled.** This diagnostic checks prerequisites for a
future PX4 software-only evaluation. It never launches the supplied file,
imports MAVSDK, connects to a simulator or reads an operator registry.
A pass closes none of the [release checklist](release-1.5.md) items.

## Prepare a disposable guest

1. Choose a trusted Linux VM image and an unprivileged account. Record the
   image digest, kernel, architecture, Git version and Python patch version.
   Use CPython 3.10–3.14 with venv, SQLite with WAL and trusted_schema support,
   local storage with advisory locks and Linux Unix-domain sockets. Use short, private paths on guest-local storage for the trials.
2. Before disconnecting, stage a clean, full Git checkout and a reviewed PX4
   software simulator build outside it. Retain the approved Nightjar commit
   and binary SHA-256 separately from the guest. Record the simulator source
   revision, build configuration, toolchain, runtime libraries and artifact
   provenance. No PX4 build is certified by this check. Never use the file
   under test to establish its own expected digest.
3. From the checkout install the development environment. Save the resolved
   dependencies outside the checkout and retain the provisioned image or
   exact wheels for repeat runs. The dev extra includes pytest, which
   supplies packaging and, on Python 3.10, tomli. No flight extra is needed.

   ```sh
   python3 -m venv "$HOME/lab-venv"
   . "$HOME/lab-venv/bin/activate"
   python -m pip install -e '.[dev]'
   python -m pip check
   python -m pip freeze --exclude-editable > "$HOME/lab-dependencies.txt"
   ```

4. Power down and detach network adapters. Have a second person inspect
   the VM configuration. Exclude USB, serial, radio and other hardware
   passthrough, shared folders, forwarded ports, host bridges and guest
   control channels. Keep real credentials and operational state out of
   the guest. Boot with loopback up. Use a trusted shell, Git configuration
   and checkout without custom filters, hooks or import overrides.

## Run the offline check

Activate the same venv after boot. Prepare empty directories in the disposable
guest with the same account, environment and mounts intended for trials.

- Set ADMIN_DIR and STATE_DIR to the two canonical absolute directories in
  the [administrator setup](key-custody.md#offline-administrator-api). Use
  mode 0700, separate trees and the planned registry database parent.
- Prepare the audit directory at `$XDG_STATE_HOME/nightjar/audit` (defaults
  to `$HOME/.local/state/nightjar/audit`) and the socket directory
  `.nightjar` under the effective user's account home, both with mode 0700.
  Use trusted paths. A missing directory fails the check.

Set NIGHTJAR_REVISION (full 40-character
commit), PX4_BINARY (guest-local executable path) and PX4_SHA256 (64 hex
characters) from the reviewed inputs. Use lowercase hex.

```sh
python scripts/simulation_readiness.py \
  --revision "$NIGHTJAR_REVISION" \
  --px4-binary "$PX4_BINARY" \
  --px4-sha256 "$PX4_SHA256" \
  --admin-dir "$ADMIN_DIR" --state-dir "$STATE_DIR"
```

| Result | Interpretation and next step |
| --- | --- |
| 0 with every row PASS | Automated prerequisites observed. Record manual isolation findings separately. |
| 1 | A prerequisite failed or could not be inspected. Retain the failed run, correct the environment and repeat the entire check. |
| 2 | Invalid invocation. Check arguments and repeat. |

Treat any other exit, incomplete output or uncertain isolation as a failed
check. Save stdout, stderr, exit status, UTC time, approved inputs, reviewer
and VM configuration with each trial. Keep digests separately. Repeat after
any change. Avoid copying private paths or secrets into public reports.

The output includes the observed Python and SQLite versions, Git HEAD,
core/dev package versions, kernel interface list and binary digest when
available. Review interface names before sharing. Git status includes
untracked, nonignored files. The script checks the Nightjar import location
and declared dependency ranges.

Linux interface enumeration uses `socket.if_nameindex()` in the calling
process, independent of the sysfs mount. Only `lo` may be present, even if
another interface is down. An unbound datagram socket reads the kernel
interface flags via SIOCGIFFLAGS without sending packets. Both UP and
LOOPBACK must be set and a second enumeration must agree. This is a snapshot.
Any later change requires another check.

Disposable subdirectories exercise locking and SQLite in the admin, state
and audit directories. This tests filesystem behavior without establishing
mount locality or durability. A private Unix socket under the actual socket
parent connects only to its own disposable listener. Both ends use the
host's Linux peer UID check. No installed host is contacted.

The binary must
be an executable regular file (no final symlink, 1 byte through 512 MiB).
A digest match establishes only byte equality at inspection time.

A loopback-only namespace cannot establish host isolation. A clean Git status
cannot establish trusted provenance or detect ignored files. This diagnostic
does not test simulator startup, runtime compatibility, clock alignment,
stop ordering or recovery. The [external acceptance criteria](simulator-boundary.md)
remain open even after a successful check and manual review.

## Retain and verify a rehearsal

Use the dev environment above for both commands. The readiness verifier uses
`packaging` from that environment to check the v1 dependency ranges. Prepare
a trusted, private output parent outside the checkout and trial directories.
Choose a new RUN_DIR for every attempt. Never reuse a failed run's name.

```sh
python scripts/simulation_readiness.py \
  --revision "$NIGHTJAR_REVISION" \
  --px4-binary "$PX4_BINARY" --px4-sha256 "$PX4_SHA256" \
  --admin-dir "$ADMIN_DIR" --state-dir "$STATE_DIR" \
  --evidence-dir "$RUN_DIR"
```

At collection time, have the reviewer capture the collector's full on-screen
output, including the printed report SHA-256, in a trusted record separate
from the bundle. Compare it with the report during review. Never substitute a
digest computed from the bundle after handoff.
Include the operator, guest image digest, reviewed configuration, actual
exit status and manual isolation findings. Preserve failures. Completed
Linux diagnostics create a private directory with one `readiness.json`,
including UTC start time, kernel, architecture, Python, SQLite, package
versions, checkout-relative import origin, observed identities, network
snapshot and each check's result. Unavailable observations may be empty.
The report retains up to 64 interface names and replaces nonprintable names
with `<redacted>`. Review before sharing. No absolute
installation paths, registry contents, credentials or executable bytes are
needed. Without `--evidence-dir` the diagnostic remains console-only.

With a working installation, the collector creates a new 0700 directory
before probing. Keep it separate from the checkout, registry, audit and
socket directories. If missing runtime imports prevent resolving the trial
paths, directory creation is deferred until after the probes. The collector
syncs the parent directory, writes and syncs a 0600 temporary file, renames
it and syncs the report directory before printing the digest. This relies
on the local filesystem honoring sync requests.

Invalid arguments, unsupported systems, interruptions or storage errors
may leave no report. Preserve any partial output separately. A missing
digest or failed publication invalidates the attempt. The writer refuses
existing directories. Never repair or complete a partial bundle by hand.

On a trusted review machine use the independently approved candidate commit,
binary SHA-256 and retained REPORT_SHA256. Do not take these values from the
bundle under review. The verifier reads only the report.

```sh
python scripts/verify_evidence.py readiness "$RUN_DIR" \
  --commit "$NIGHTJAR_REVISION" --px4-sha256 "$PX4_SHA256" \
  --sha256 "$REPORT_SHA256"
```

| Verifier exit | Meaning |
| --- | --- |
| 0 | Consistent record of passing automated prerequisites only |
| 4 | Consistent record of failed prerequisites. Keep it and repeat after correction. |
| 1 or 2 | Rejected evidence or invalid invocation. Investigate before repeating. |

The registry, audit and socket peer rows contain only yes/no results.
The verifier checks their presence, type and agreement with the overall
outcome. It has no independent observations to confirm these three checks.
A complete rewrite can pass if the reviewer also trusts a replacement
digest. The report is unsigned. The separately retained output and original
digest are therefore essential.

Treat any other outcome as incomplete. Review the manual checklist above,
including hardware passthrough, host channels, mount locality and credential
isolation, with a second person. Record unresolved items explicitly. A digest
detects later changes relative to a trusted copy. It cannot authenticate the
collector, prove that observations were truthful or rule out changes during
or after collection. Neither this report nor a manual isolation review closes
the external simulator boundary, PX4 acceptance or human release review.
