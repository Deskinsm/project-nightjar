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


def test_static_preview_matches_completed_mission(monkeypatch):
    monkeypatch.chdir(CLIENT.parents[1])
    build = runpy.run_path(str(CLIENT / "samples.py"))
    html = (CLIENT / "inspector.html").read_text(encoding="utf-8")
    preview = html.split("<!-- preview start -->")[1].split("<!-- preview end -->")[0]
    assert preview == build["preview"](build["fixtures"]()[0])
    assert preview.count('class="row"') == 10
    assert "altitude_m" in preview and "Takeoff started" in preview
    assert "<script" not in preview


def test_observatory_uses_nightjar_mark():
    from xml.etree import ElementTree

    logo = ElementTree.parse(CLIENT.parents[1] / "docs/assets/nightjar.svg").getroot()
    page = (CLIENT / "inspector.html").read_text(encoding="utf-8")
    inline = ElementTree.fromstring(
        "<svg " + page.split("<svg ", 1)[1].split("</svg>")[0] + "</svg>"
    )
    assert logo.attrib["viewBox"] == inline.attrib["viewBox"]
    assert [path.attrib for path in logo] == [path.attrib for path in inline]


def test_replay_shares_inspector_samples_and_mark():
    marker = '<script id="samples" type="application/json">'
    html = (CLIENT / "replay.html").read_text(encoding="utf-8")
    inspector = (CLIENT / "inspector.html").read_text(encoding="utf-8")
    assert json.loads(html.split(marker)[1].split("</script>")[0]) == json.loads(
        inspector.split(marker)[1].split("</script>")[0]
    )
    assert (CLIENT.parents[1] / "docs/assets/nightjar.svg").read_text(
        encoding="utf-8"
    ).strip() in html
    assert "default-src 'none'" in html
    assert "<script src=" not in html
