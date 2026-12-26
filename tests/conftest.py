from pathlib import Path

import pytest

from nightjar.audit import default_audit_directory


@pytest.fixture
def ledger(monkeypatch, tmp_path: Path) -> Path:
    """Keep CLI tests out of the operator's audit directory on both platforms."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    return default_audit_directory() / "rejections.jsonl"


@pytest.fixture
def huge_holds():
    """Two 4,300-digit holds overflow the default decimal formatting limit when summed."""
    import sys

    limit = getattr(sys, "get_int_max_str_digits", lambda: 0)()
    duration = 10 ** min(limit or 4300, 4300) - 1
    return {
        "mission_id": "42b6a3fd-1b5c-4d2a-9c86-b82679b2f88c",
        "description": "Two extreme holds",
        "actions": [
            {"type": "takeoff", "altitude_m": 5},
            {"type": "hold", "duration_seconds": duration},
            {"type": "hold", "duration_seconds": duration},
            {"type": "land"},
        ],
    }
