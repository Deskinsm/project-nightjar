"""Keep the offline inspector's precomputed examples aligned with the Python verifier."""

import json
import runpy
from pathlib import Path

CLIENT = Path(__file__).resolve().parents[1] / "clients" / "observatory"


def test_bundled_samples_match_verifier(monkeypatch):
    monkeypatch.chdir(CLIENT.parents[1])
    build = runpy.run_path(str(CLIENT / "samples.py"))
    html = (CLIENT / "inspector.html").read_text(encoding="utf-8")
    raw = html.split('<script id="samples" type="application/json">')[1].split("</script>")[0]
    bundled = json.loads(raw)
    assert bundled == build["fixtures"]()
    original, replay, failed, changed = bundled
    assert [original["checkpoint"], replay["checkpoint"], failed["checkpoint"]] == [10, None, 7]
    assert changed["failed"] == 3
    assert json.loads(replay["rows"][0])["details"]["reason_code"] == "approval_replay"
    assert json.loads(failed["rows"][-1])["details"]["recovery_status"] == "landing_confirmed"
    assert "connect-src 'none'" in html
    assert "<script src=" not in html
