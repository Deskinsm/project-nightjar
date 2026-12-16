# Preparing an isolated Linux lab for Nightjar 1.5

**External dispatch stays disabled.** This diagnostic checks prerequisites for a
future PX4 software-only evaluation. It never launches the supplied file,
imports MAVSDK, connects to a simulator or reads an operator registry.
A pass closes none of the [release checklist](release-1.5.md) items.

## Prepare a disposable guest

1. Choose a trusted Linux VM image and an unprivileged account. Record the
   image digest, kernel, architecture, Git version and Python patch version.
   Use CPython 3.10–3.14 with venv, SQLite with WAL and trusted_schema support,
   local storage with advisory locks and Linux Unix-domain sockets. Keep
   TMPDIR short, private and on the same guest-local filesystem intended for
   the trials.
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

Activate the same venv after boot. Set NIGHTJAR_REVISION (full 40-character
commit), PX4_BINARY (guest-local executable path) and PX4_SHA256 (64 hex
characters) from the reviewed inputs. Use lowercase hex.

```sh
python scripts/simulation_readiness.py \
  --revision "$NIGHTJAR_REVISION" \
  --px4-binary "$PX4_BINARY" \
  --px4-sha256 "$PX4_SHA256"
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

The script checks Git status including untracked, nonignored files, the
Nightjar import location and declared core/dev version ranges. It checks
the current network namespace via sysfs, tests locking and SQLite in a
temporary directory and binds a disposable local Unix socket. It checks for
the peer credential constant without authenticating a peer. The binary must
be an executable regular file (no final symlink, 1 byte through 512 MiB).
A digest match establishes only byte equality at inspection time.

A loopback-only namespace cannot establish host isolation. A clean Git status
cannot establish trusted provenance or detect ignored files. This diagnostic
does not test simulator startup, runtime compatibility, clock alignment,
stop ordering or recovery. The [external acceptance criteria](simulator-boundary.md)
remain open even after a successful check and manual review.
