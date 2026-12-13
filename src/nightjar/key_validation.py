"""Shared public-key validation before enrollment or approval verification."""


def valid_ed25519_point(raw: bytes) -> bool:
    """Require full point validation. Keep unrelated commands importable."""
    if not isinstance(raw, bytes) or len(raw) != 32:
        return False
    try:
        from nacl.bindings import crypto_core_ed25519_is_valid_point
        from nacl.exceptions import UnavailableError
    except (ImportError, OSError):
        return False
    try:
        return crypto_core_ed25519_is_valid_point(raw)
    except UnavailableError:
        return False
