from __future__ import annotations

import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from nightjar.approval import ApprovalError, ApprovalPayload, SignedApproval, verify_approval
from nightjar.models import Mission
from nightjar.policy import PolicyEngine, PolicyLimits
from nightjar.replay import NonceStore


class ApprovalPolicyError(ApprovalError):
    """Raised when a validly signed approval covers a mission that fails policy.

    The policy hash binds the limits, not the decision. Re-evaluating here keeps
    authorization self-contained instead of relying on an earlier caller check.
    """


def verify_and_consume_approval(
    *,
    envelope: SignedApproval,
    public_key: Ed25519PublicKey,
    mission: Mission,
    limits: PolicyLimits,
    expected_executor: str,
    nonce_store: NonceStore,
    now_unix: int | None = None,
    max_clock_skew_seconds: int = 30,
    max_lifetime_seconds: int = 300,
) -> ApprovalPayload:
    """Legacy v1 compatibility tests only. Never use this for dispatch.

    This helper trusts a caller-provided key and nonce store. It cannot
    establish enrollment, revocation or supervisor admission. Execution
    paths must use the supervised v2 host.
    """

    current_time = int(time.time()) if now_unix is None else now_unix

    payload = verify_approval(
        envelope=envelope,
        public_key=public_key,
        mission=mission,
        limits=limits,
        expected_executor=expected_executor,
        now_unix=current_time,
        max_clock_skew_seconds=max_clock_skew_seconds,
        max_lifetime_seconds=max_lifetime_seconds,
    )

    decision = PolicyEngine(limits).evaluate(mission)
    if not decision.approved:
        raise ApprovalPolicyError(
            "Signed approval covers a mission that fails policy: " + "; ".join(decision.reasons)
        )

    nonce_store.consume(
        nonce=payload.nonce,
        mission_sha256=payload.mission_sha256,
        policy_sha256=payload.policy_sha256,
        executor=payload.executor,
        expires_at_unix=payload.expires_at_unix,
        now_unix=current_time,
    )

    return payload
