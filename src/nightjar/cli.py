from __future__ import annotations

import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from nightjar.approval import SignedApproval
from nightjar.audit import Rejection, write_rejection_best_effort
from nightjar.audit_chain import verify_audit
from nightjar.models import Mission
from nightjar.policy import PolicyDecision, PolicyEngine, PolicyLimits


def load_mission(path: Path) -> Mission:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return Mission.model_validate(payload)


def load_signed_approval(path: Path) -> SignedApproval:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return SignedApproval.model_validate(payload)


def load_ed25519_public_key(path: Path) -> Ed25519PublicKey:
    key = load_pem_public_key(path.read_bytes())

    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Approval key must be an Ed25519 public key.")

    return key


def print_decision(
    mission: Mission,
    decision: PolicyDecision,
) -> None:
    print(f"Mission: {mission.mission_id}")
    print(f"Description: {json.dumps(mission.description, ensure_ascii=True)}")
    print(f"Policy decision: {'APPROVED' if decision.approved else 'REJECTED'}")

    for reason in decision.reasons:
        print(f"  - {reason}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nightjar")
    subparsers = parser.add_subparsers(dest="command", required=True)

    approve = subparsers.add_parser(
        "approve",
        help="Review and sign a v2 simulation proposal offline (POSIX only).",
        allow_abbrev=False,
    )
    approve.add_argument("mission", type=Path)
    approve.add_argument("--home", type=Path, required=True, help="Trusted telemetry snapshot.")
    approve.add_argument("--executor", choices=("dry-run", "mavsdk-sim"), required=True)
    approve.add_argument("--installation-id", required=True, help="Administrator-confirmed UUID.")
    approve.add_argument(
        "--key-id", required=True, help="Independently confirmed full fingerprint."
    )
    approve.add_argument(
        "--private-key", type=Path, required=True, help="Absolute keygen PEM path."
    )
    approve.add_argument(
        "--ttl-seconds",
        type=int,
        default=120,
        help="Default 120. MAVSDK 120-300 seconds, dry-run 1-300 seconds.",
    )
    approve.add_argument(
        "--output",
        type=Path,
        required=True,
        help="New absolute file under a private parent outside Git.",
    )

    keygen = subparsers.add_parser(
        "keygen", help="Create an encrypted offline Ed25519 key pair (POSIX only)."
    )
    keygen.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="New absolute directory under a private parent outside Git.",
    )

    audit = subparsers.add_parser("audit", help="Inspect an audit log offline.")
    verify = audit.add_subparsers(dest="audit_command", required=True).add_parser("verify")
    verify.add_argument("path", type=Path)
    verify.add_argument("--checkpoint", help="Require a previously trusted chain head.")

    validate = subparsers.add_parser(
        "validate",
        help="Validate and policy-check a mission.",
    )
    validate.add_argument("mission", type=Path)

    run = subparsers.add_parser(
        "run",
        help="Request a supervised dry run or explicit in-process simulation.",
        allow_abbrev=False,
    )
    run.add_argument("mission", type=Path)
    run.add_argument(
        "--executor",
        choices=("dry-run", "mavsdk-sim", "mavsdk"),
        required=True,
        help="Executor authorized by the signed approval.",
    )
    run.add_argument(
        "--approval-file",
        type=Path,
        required=True,
        help="Signed approval envelope in JSON format.",
    )
    run.add_argument(
        "--in-process",
        action="store_true",
        help="Use the local MAVSDK model only. No PX4 connection.",
    )
    home = subparsers.add_parser(
        "home",
        help="Trusted home commands.",
    )
    home_sub = home.add_subparsers(dest="home_command", required=True)
    snapshot = home_sub.add_parser(
        "snapshot",
        help="Capture the vehicle home from telemetry and write it to a file.",
    )
    snapshot.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Path to write the home snapshot JSON.",
    )
    snapshot.add_argument(
        "--system-address",
        default="udpin://127.0.0.1:14540",
        help="MAVSDK system address. Defaults to the loopback PX4 endpoint.",
    )

    return parser


def main() -> int:
    args = build_parser().parse_args()

    if args.command == "approve":
        from nightjar.approve import run_approve

        return run_approve(args)

    if args.command == "keygen":
        from nightjar.keygen import run_keygen

        return run_keygen(args.output_dir)

    if args.command == "audit":
        try:
            with args.path.open("rb") as source:
                result = verify_audit(source, args.checkpoint)
        except OSError as exc:
            print(f"Audit read failed: {type(exc).__name__}")
            return 2
        except ValueError as exc:
            print(f"Audit verification failed: {exc}")
            return 1
        print(f"Chain consistent: records={result.records} head={result.head}")
        if result.checkpoint_line is None:
            print("No trusted checkpoint supplied. Rewrites and tail deletion may go undetected.")
        else:
            print(f"Trusted checkpoint covers records through line {result.checkpoint_line}.")
        return 0

    if args.command == "home":
        return _home_snapshot(args)

    mission = None

    def reject(reason: Rejection) -> int:
        write_rejection_best_effort(
            mission=mission,
            command=args.command,
            executor=getattr(args, "executor", None),
            reason=reason,
        )
        return reason.exit_code

    if args.command == "validate":
        try:
            mission = load_mission(args.mission)
        except (OSError, ValueError, RecursionError):
            print("Mission could not be loaded.")
            return reject(Rejection.MISSION_LOAD_ERROR)
        decision = PolicyEngine(PolicyLimits()).evaluate(mission)
        print_decision(mission, decision)
        return 0 if decision.approved else reject(Rejection.POLICY_VIOLATION)

    from nightjar.supervised_run import UncertainResult, parse_mission, submit

    try:
        with args.mission.open("rb") as source:
            proposal = source.read(65537)
        mission = parse_mission(proposal)
    except (OSError, ValueError, RecursionError):
        print("Mission could not be loaded.")
        return reject(Rejection.MISSION_LOAD_ERROR)
    if not PolicyEngine(PolicyLimits()).evaluate(mission).approved:
        print("Mission violates policy.")
        return reject(Rejection.POLICY_VIOLATION)
    if args.executor == "mavsdk" or (args.executor == "mavsdk-sim") != args.in_process:
        print(
            "Only --executor mavsdk-sim with --in-process can use the simulation model. PX4 disabled."
        )
        return reject(Rejection.EXECUTOR_DISABLED)
    try:
        with args.approval_file.open("rb") as source:
            data = source.read(8193)
        if len(data) > 8192:
            raise ValueError
    except (OSError, ValueError):
        print("Authorization material could not be loaded.")
        return reject(Rejection.AUTHORIZATION_LOAD_ERROR)
    try:
        if args.in_process:
            code = submit(proposal, data, simulation=True)
        else:
            code = submit(proposal, data)
    except UncertainResult:
        print("Supervisor response lost. Check host evidence. The approval may be spent.")
        return 5
    except (OSError, ValueError, KeyError, RuntimeError):
        print("Supervisor unavailable.")
        return reject(Rejection.ADMISSION_CLOSED)
    print(
        {
            0: "In-process simulation complete. No PX4 connection."
            if args.in_process
            else "Signed approval verified and consumed. Dry run complete.",
            1: "Mission violates policy.",
            2: "Mission could not be loaded.",
            3: "Authorization material could not be loaded.",
            4: "Authorization refused. Check the supervisor rejection ledger.",
            5: "Execution or evidence failed. The approval may be spent.",
            6: "Simulation home unavailable. The approval is spent.",
            7: "Simulation home mismatch. The approval is spent.",
        }[code]
    )
    return code


def _home_snapshot(args: argparse.Namespace) -> int:
    """Capture home from telemetry. Never accepts a client-supplied origin."""
    import asyncio

    from nightjar.home import snapshot_from_telemetry
    from nightjar.mavsdk_executor import HomeUnavailableError, MavsdkExecutorError

    async def capture() -> int:
        try:
            from mavsdk import System
        except ImportError as exc:
            print(f"MAVSDK is not installed: {exc}")
            return 5

        drone = System()
        try:
            await drone.connect(system_address=args.system_address)
            async for state in drone.core.connection_state():
                if state.is_connected:
                    break
            async for health in drone.telemetry.health():
                if health.is_home_position_ok and health.is_global_position_ok:
                    break
            else:
                raise HomeUnavailableError("Health stream ended before home was OK.")
            async for home in drone.telemetry.home():
                snapshot = snapshot_from_telemetry(
                    latitude_deg=home.latitude_deg,
                    longitude_deg=home.longitude_deg,
                    absolute_altitude_m=home.absolute_altitude_m,
                )
                break
            else:
                raise HomeUnavailableError("Home stream ended before a position arrived.")
        except (HomeUnavailableError, MavsdkExecutorError, asyncio.TimeoutError) as exc:
            print(f"Home unavailable: {exc}")
            return 6
        finally:
            stop = getattr(drone, "_stop_mavsdk_server", None)
            if callable(stop):
                try:
                    stop()
                except Exception as exc:  # noqa: BLE001
                    print(f"MAVSDK server stop failed: {type(exc).__name__}")

        args.output.write_text(snapshot.model_dump_json(indent=2), encoding="utf-8")
        print(f"Home snapshot written to {args.output}")
        return 0

    return asyncio.run(capture())


if __name__ == "__main__":
    raise SystemExit(main())
