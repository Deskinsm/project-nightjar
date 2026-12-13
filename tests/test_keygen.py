import base64
import hashlib
import os
import stat
import sys
import warnings

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from nightjar import cli, keygen

SECRET = "test only café 9384"


@pytest.fixture
def target(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX key generation")
    path = tmp_path.resolve() / "new"
    monkeypatch.setattr(sys, "argv", ["nightjar", "keygen", "--output-dir", str(path)])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(keygen.getpass, "getpass", lambda prompt: SECRET)
    return path


def test_windows_closed(tmp_path, capsys):
    if os.name == "posix":
        pytest.skip("Windows-only ACL refusal")
    assert keygen.run_keygen(tmp_path / "new") == 2
    assert "POSIX" in capsys.readouterr().err
    assert not (tmp_path / "new").exists()


def test_encrypted_round_trip(target, capsys, monkeypatch):
    from Cryptodome.Util.asn1 import DerObjectId, DerOctetString, DerSequence

    prompts = []

    def answer(prompt):
        prompts.append(prompt)
        return SECRET

    monkeypatch.setattr(keygen.getpass, "getpass", answer)
    assert cli.main() == 0
    assert len(prompts) == 2
    out, err = capsys.readouterr()
    assert not err and SECRET not in out and "PRIVATE KEY" not in out
    assert {f.name for f in target.iterdir()} == {"private.pem", "public.pem"}
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    for f in target.iterdir():
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    pem = (target / "private.pem").read_bytes()
    assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    public = cli.load_ed25519_public_key(target / "public.pem")
    assert hashlib.sha256(public.public_bytes_raw()).hexdigest() in out
    assert load_pem_private_key(pem, SECRET.encode()).public_key() == public
    with pytest.raises(ValueError):
        load_pem_private_key(pem, b"wrong")
    with pytest.raises(TypeError):
        load_pem_private_key(pem, None)

    def seq(value):
        return list(DerSequence().decode(value))

    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]), validate=True)
    algorithm, _ = seq(der)
    pbes2, params = seq(algorithm)
    assert DerObjectId().decode(pbes2).value == "1.2.840.113549.1.5.13"
    kdf, cipher = seq(params)
    assert DerObjectId().decode(seq(kdf)[0]).value == "1.3.6.1.4.1.11591.4.11"
    salt, n, r, p = seq(seq(kdf)[1])
    assert (len(DerOctetString().decode(salt).payload), n, r, p) == (16, 131072, 8, 1)
    assert DerObjectId().decode(seq(cipher)[0]).value == "2.16.840.1.101.3.4.1.42"
    assert len(DerOctetString().decode(seq(cipher)[1]).payload) == 16
    assert cli.main() == 2
    assert len(prompts) == 2 and (target / "private.pem").read_bytes() == pem


@pytest.mark.parametrize(
    "answers",
    [
        ["", ""],
        [" " * 12, " " * 12],
        ["a", "a"],
        ["é" * 11, "é" * 11],
        [SECRET, "other"],
        [SECRET, KeyboardInterrupt()],
        [EOFError()],
    ],
)
def test_bad_prompt(target, answers, monkeypatch, capsys):
    def answer(prompt):
        value = answers.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value

    monkeypatch.setattr(keygen.getpass, "getpass", answer)
    assert cli.main() == 2
    out, err = capsys.readouterr()
    assert not out and SECRET not in err and not target.exists()


def test_no_echo_fallback_or_pipe(target, monkeypatch):
    calls = []

    def fallback(prompt):
        calls.append(prompt)
        warnings.warn("echo", keygen.getpass.GetPassWarning, stacklevel=1)
        return SECRET

    monkeypatch.setattr(keygen.getpass, "getpass", fallback)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert cli.main() == 2
    assert not calls
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli.main() == 2
    assert len(calls) == 1 and not target.exists()


@pytest.mark.parametrize(
    "case", ["permissions", "git", "link", "parent_link", "relative", "traversal"]
)
def test_unsafe_path_before_prompt(target, case, monkeypatch):
    parent = target.parent
    path = target
    if case == "permissions":
        parent.chmod(0o755)
    elif case == "git":
        (parent / ".git").touch()
    elif case == "link":
        target.symlink_to(parent / "absent")
    elif case == "parent_link":
        (parent / "alias").symlink_to(parent)
        path = parent / "alias" / "new"
    elif case == "relative":
        path = "relative"
    else:
        path = parent / ".." / parent.name / "new"
    monkeypatch.setattr(keygen, "_prompt", lambda: pytest.fail("prompted"))
    monkeypatch.setattr(sys, "argv", ["nightjar", "keygen", "--output-dir", str(path)])
    assert cli.main() == 2
    assert not target.exists()


@pytest.mark.parametrize("params", [{"iteration_count": 1024}, {"salt_size": 8}])
def test_bad_export_never_published(target, monkeypatch, params):
    from Cryptodome.PublicKey import ECC

    original = ECC.EccKey.export_key

    def weaker(self, **kwargs):
        kwargs["prot_params"].update(params)
        return original(self, **kwargs)

    monkeypatch.setattr(ECC.EccKey, "export_key", weaker)
    assert cli.main() == 2 and not target.exists()


def test_competing_creator(target, monkeypatch):
    def race(password, generate):
        target.mkdir()
        (target / "private.pem").write_bytes(b"existing")
        return b"example", b"example", "example"

    monkeypatch.setattr(keygen, "_generate", race)
    assert cli.main() == 2
    assert (target / "private.pem").read_bytes() == b"existing"
    assert not (target / "public.pem").exists()


def test_twelve_characters_preserve_utf8(target, monkeypatch):
    phrase = "é" * 11 + " "
    monkeypatch.setattr(keygen.getpass, "getpass", lambda prompt: phrase)
    assert keygen._prompt() == phrase.encode("utf-8")


@pytest.mark.parametrize("fail_at", [1, 2])
def test_failed_sync_reports_partial_state(target, monkeypatch, capsys, fail_at):
    calls = 0

    def fail(fd):
        nonlocal calls
        calls += 1
        if calls == fail_at:
            raise OSError(SECRET)

    monkeypatch.setattr(keygen.os, "fsync", fail)
    monkeypatch.setattr(
        keygen, "_generate", lambda password, generate: (b"example", b"example", "example")
    )
    assert cli.main() == 2
    out, err = capsys.readouterr()
    assert not out and SECRET not in err and "incomplete" in err
    assert calls == fail_at
    assert (target / "private.pem").exists()
    assert not (target / "public.pem").exists()
