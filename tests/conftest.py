from pathlib import Path

import pytest

from nightjar.audit import default_audit_directory


@pytest.fixture
def ledger(monkeypatch, tmp_path: Path) -> Path:
    """Keep CLI tests out of the operator's audit directory on both platforms."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    return default_audit_directory() / "rejections.jsonl"
