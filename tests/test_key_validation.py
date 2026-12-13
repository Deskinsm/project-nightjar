import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nightjar.key_validation import valid_ed25519_point

# The eight small-order encodings have five distinct y coordinates.
P = 2**255 - 19
SIGN = 1 << 255
Y = int.from_bytes(
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little"
)


@pytest.mark.parametrize(
    "encoded",
    [
        0,
        SIGN,
        1,
        P - 1,
        Y,
        Y | SIGN,
        P - Y,
        (P - Y) | SIGN,
        P,
        P + 1,
        SIGN | 1,
        (P - 1) | SIGN,
        2**256 - 1,
    ],
)
def test_reject_small_order_and_noncanonical_points(encoded):
    assert not valid_ed25519_point(encoded.to_bytes(32, "little"))


def test_valid_point_and_length():
    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    assert valid_ed25519_point(raw)
    assert not valid_ed25519_point(raw[:-1])
    assert not valid_ed25519_point(raw + b"x")


def test_missing_bindings_fail_closed(monkeypatch):
    import sys

    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    monkeypatch.setitem(sys.modules, "nacl.bindings", None)
    assert not valid_ed25519_point(raw)


def test_minimal_build_fails_closed(monkeypatch):
    from nacl import bindings
    from nacl.exceptions import UnavailableError

    def unavailable(raw):
        raise UnavailableError("minimal build")

    monkeypatch.setattr(bindings, "crypto_core_ed25519_is_valid_point", unavailable)
    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    assert not valid_ed25519_point(raw)


def test_mixed_order_point_is_rejected():
    # Adding the order-two point to the base point negates both coordinates.
    base_y = 4 * pow(5, -1, P) % P
    assert valid_ed25519_point(base_y.to_bytes(32, "little"))
    mixed = (P - base_y) | SIGN
    assert not valid_ed25519_point(mixed.to_bytes(32, "little"))
