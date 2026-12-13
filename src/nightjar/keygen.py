"""Interactive offline generation only. No enrollment, signing or simulator access."""

from __future__ import annotations

import base64
import getpass
import hmac
import os
import stat
import sys
import warnings
from contextlib import ExitStack
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)

from nightjar.key_registry import fingerprint


def _check_profile(der: bytes) -> None:
    """Allow exactly the expected PKCS#8 structure, including all algorithm parameters."""
    from Cryptodome.Util.asn1 import DerObjectId, DerOctetString, DerSequence

    def pair(data):
        return DerSequence().decode(data, strict=True, nr_elements=2)

    algorithm, encrypted = pair(der)
    kdf, cipher = pair(pair(algorithm)[1])
    params = DerSequence().decode(pair(kdf)[1], strict=True, nr_elements=4)
    salt = DerOctetString().decode(params[0]).payload
    iv = DerOctetString().decode(pair(cipher)[1]).payload
    ciphertext = DerOctetString().decode(encrypted).payload
    if (len(salt), len(iv), len(ciphertext)) != (16, 16, 64):
        raise ValueError("Unexpected export lengths")
    # Rebuild independently. Only salt, IV and encrypted bytes may vary.
    scrypt = DerSequence(
        [DerObjectId("1.3.6.1.4.1.11591.4.11"), DerSequence([DerOctetString(salt), 131072, 8, 1])]
    )
    aes = DerSequence([DerObjectId("2.16.840.1.101.3.4.1.42"), DerOctetString(iv)])
    pbes2 = DerSequence([DerObjectId("1.2.840.113549.1.5.13"), DerSequence([scrypt, aes])])
    if DerSequence([pbes2, DerOctetString(ciphertext)]).encode() != der:
        raise ValueError("Unexpected encryption profile")


def _generate(password: bytes, generate) -> tuple[bytes, bytes, str]:
    key = generate(curve="Ed25519")
    der = key.export_key(
        format="DER",
        passphrase=password,
        protection="scryptAndAES256-CBC",
        prot_params={
            "iteration_count": 2**17,
            "block_size": 8,
            "parallelization": 1,
            "salt_size": 16,
        },
    )
    _check_profile(der)
    body = b"".join(base64.b64encode(der[i : i + 48]) + b"\n" for i in range(0, len(der), 48))
    pem = (
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + body + b"-----END ENCRYPTED PRIVATE KEY-----\n"
    )
    restored = load_pem_private_key(pem, password)
    if not isinstance(restored, Ed25519PrivateKey):
        raise TypeError("Wrong key type")
    public = restored.public_key()
    if public.public_bytes_raw() != key.public_key().export_key(format="raw"):
        raise ValueError("Key mismatch")
    return (
        pem,
        public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
        fingerprint(public),
    )


_MIN_CHARS = 12


def _prompt() -> bytes:
    if not sys.stdin.isatty():
        raise ValueError
    with warnings.catch_warnings():
        # getpass must never fall back to echoed input.
        warnings.simplefilter("error", getpass.GetPassWarning)
        first = getpass.getpass(f"New key passphrase (minimum {_MIN_CHARS} characters): ")
        second = getpass.getpass("Confirm passphrase: ").encode("utf-8")
    if len(first) < _MIN_CHARS or not first.strip() or "\0" in first:
        raise ValueError
    password = first.encode("utf-8")
    if not hmac.compare_digest(password, second):
        raise ValueError
    return password


def _directory(stack: ExitStack, parent: int | None, name: str) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if info.st_uid not in (0, os.geteuid()) or (
        info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
    ):
        raise ValueError
    try:
        os.stat(".git", dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return fd
    raise ValueError


def _private_parent(stack: ExitStack, path: Path) -> int:
    if path.anchor != "/" or not path.name or ".." in path.parts:
        raise ValueError
    parent = None
    for part in path.parent.parts:
        parent = _directory(stack, parent, part)
    info = os.fstat(parent)
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError
    return parent


def _parent(stack: ExitStack, path: Path) -> int:
    parent = _private_parent(stack, path)
    try:
        os.stat(path.name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return parent
    raise FileExistsError


def _write(directory: int, name: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise ValueError
        stream.write(data)
        stream.flush()
        os.fsync(fd)


def run_keygen(path: Path) -> int:
    if os.name != "posix":
        print("Key generation requires POSIX permission checks.", file=sys.stderr)
        return 2
    error = "Use a new absolute directory under a private parent outside Git."
    try:
        with ExitStack() as stack:
            parent = _parent(stack, path)
            error = f"Use a private terminal and matching passphrases of at least {_MIN_CHARS} characters."
            # Check the optional provider before requesting a secret.
            from Cryptodome.PublicKey import ECC

            password = _prompt()
            error = "Encrypted key generation or profile verification failed."
            private, public, key_id = _generate(password, ECC.generate)
            del password
            error = "Output creation failed. Check for an existing directory."
            os.mkdir(path.name, 0o700, dir_fd=parent)
            error = "Key output incomplete. Quarantine this directory and retry with a new name."
            directory = _directory(stack, parent, path.name)
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError
            _write(directory, "private.pem", private)
            # Persist the private directory entry before exposing the shareable half.
            os.fsync(directory)
            _write(directory, "public.pem", public)
            os.fsync(directory)
            os.fsync(parent)
    except ImportError:
        error = "Install the keygen extra to enable encrypted export."
    except (Exception, KeyboardInterrupt):  # noqa: BLE001
        # Never forward terminal, provider or filesystem exceptions containing input.
        print(error, file=sys.stderr)
        return 2
    else:
        print(f"Ed25519 key_id={key_id}")
        print(
            "Keep private.pem private. Confirm the full fingerprint independently before enrollment."
        )
        return 0
    print(error, file=sys.stderr)
    return 2
