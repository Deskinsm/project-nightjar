"""Shared public-key validation before enrollment or approval verification."""

from nacl.bindings import crypto_core_ed25519_is_valid_point


def valid_ed25519_point(raw: bytes) -> bool:
    """Check the point itself. A raw-byte round trip only checks serialization."""
    return isinstance(raw, bytes) and len(raw) == 32 and crypto_core_ed25519_is_valid_point(raw)
