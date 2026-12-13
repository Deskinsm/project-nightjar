"""Legacy v1 PX4 simulation acceptance only. Excluded from the installed CLI."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from pydantic import ValidationError

from nightjar.approval import ApprovalError
from nightjar.audit import Rejection, write_rejection_best_effort
from nightjar.cli import load_ed25519_public_key, load_mission, load_signed_approval
from nightjar.policy import PolicyEngine, PolicyLimits
from nightjar.replay import ApprovalReplayError, SQLiteNonceStore


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser(
        "run",
        help="Authorize and execute a mission.",
    )
    run.add_argument("mission", type=Path)
    run.add_argument(
        "--executor",
        choices=("mavsdk",),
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
        "--public-key-file",
        type=Path,
        required=True,
        help="Trusted Ed25519 approver public key in PEM format.",
    )
    run.add_argument(
        "--nonce-db",
        type=Path,
        required=True,
        help="Disposable acceptance database.",
    )

    args = parser.parse_args()
    fixtures = Path(__file__).resolve().parents[1] / "missions"
    if args.mission.resolve() not in {
        fixtures / "mavsdk_simulation_mission.json",
        fixtures / "example_mission.json",  # unsupported-action negative test
    }:
        parser.error("Only repository acceptance fixtures are allowed")
    mission = None

    def reject(reason: Rejection) -> int:
        write_rejection_best_effort(
            mission=mission,
            command=args.command,
            executor=getattr(args, "executor", None),
            reason=reason,
        )
        return reason.exit_code

    def reject_authorization(exc: Exception) -> int:
        print(f"Execution blocked: {exc}")
        if isinstance(exc, ApprovalReplayError):
            return reject(Rejection.APPROVAL_REPLAY)
        if isinstance(exc, sqlite3.Error):
            return reject(Rejection.NONCE_STORE_ERROR)
        return reject(Rejection.APPROVAL_INVALID)

    try:
        mission = load_mission(args.mission)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        print(f"Mission could not be loaded: {exc}")
        return reject(Rejection.MISSION_LOAD_ERROR)

    limits = PolicyLimits()
    policy_engine = PolicyEngine(limits)

    decision = policy_engine.evaluate(mission)
    if not decision.approved:
        return reject(Rejection.POLICY_VIOLATION)

    try:
        envelope = load_signed_approval(args.approval_file)
        public_key = load_ed25519_public_key(args.public_key_file)
        nonce_store = SQLiteNonceStore(args.nonce_db)
    except (
        OSError,
        json.JSONDecodeError,
        ValidationError,
        ValueError,
        TypeError,
        UnsupportedAlgorithm,
        sqlite3.Error,
    ) as exc:
        print(f"Authorization material could not be loaded: {exc}")
        return reject(Rejection.AUTHORIZATION_LOAD_ERROR)

    if args.executor == "mavsdk":
        # Approval consumption stays inside MavsdkExecutor so capability and
        # policy checks can reject the mission before the nonce is spent.
        try:
            from nightjar.mavsdk_executor import (
                HomeMismatchError,
                HomeUnavailableError,
                MavsdkExecutor,
                MavsdkExecutorError,
                MavsdkPolicyRejectedError,
                UnsupportedMavsdkActionError,
            )

            executor = MavsdkExecutor(
                public_key=public_key,
                nonce_store=nonce_store,
                limits=limits,
            )
            result = executor.execute(mission, approval=envelope)
        except (ApprovalError, ApprovalReplayError, sqlite3.Error) as exc:
            return reject_authorization(exc)
        except (UnsupportedMavsdkActionError, MavsdkPolicyRejectedError) as exc:
            print(f"Execution blocked: {exc}")
            if isinstance(exc, UnsupportedMavsdkActionError):
                return reject(Rejection.UNSUPPORTED_ACTION)
            return reject(Rejection.MAVSDK_POLICY_REJECTED)
        except HomeUnavailableError as exc:
            print(f"Home unavailable: {exc}")
            return reject(Rejection.HOME_UNAVAILABLE)
        except HomeMismatchError as exc:
            print(f"Home mismatch: {exc}")
            return reject(Rejection.HOME_MISMATCH)
        except MavsdkExecutorError as exc:
            print(f"Execution failed: {exc}")
            return 5
        except Exception as exc:  # noqa: BLE001
            print(f"Execution failed: {exc}")
            return 5

        print("Signed approval verified and consumed.")
        print(f"MAVSDK simulation complete. Audit log: {result.log_path}")
        return 0

    print(f"Unsupported executor: {args.executor}")
    return 5


if __name__ == "__main__":
    raise SystemExit(main())
