"""Refresh the standalone sample data from the repository root with Nightjar installed."""

import hashlib
import io
import json
import re
from html import escape
from pathlib import Path
from uuid import UUID

from nightjar.audit import Rejection
from nightjar.audit_chain import GENESIS, encode_record, verify_audit
from nightjar.cli import load_mission
from nightjar.security import mission_sha256, sha256_hex

HTML = Path(__file__).with_name("inspector.html")
MISSION = load_mission(Path("missions/mavsdk_simulation_mission.json"))
HOME = {
    "altitude_mm": 488000,
    "latitude_e7": 473977419,
    "longitude_e7": 85455938,
    "source": "telemetry",
}
EXEC = {"executor": "mavsdk"}


def flight(failed=False):
    mission = (
        MISSION.model_copy(update={"mission_id": UUID("409f75f1-78ac-41e1-acfe-e4d8490c618c")})
        if failed
        else MISSION
    )

    def event(second, name, **details):
        return {
            "timestamp_utc": f"2026-12-12T14:{45 if failed else 32}:{second:02d}+00:00",
            "mission_id": str(mission.mission_id),
            "event": name,
            "details": details,
        }

    def home(second, phase):
        return event(
            second,
            "home_check",
            phase=phase,
            frame_id="home_ned_v1",
            home_sha256=sha256_hex(HOME),
            bound=HOME,
            live=HOME,
            within_tolerance=True,
        )

    yield event(
        0, "mission_started", **EXEC, description=mission.description, system_address="simulation"
    )
    yield home(1, "pre_arm")
    for i, action in enumerate(mission.actions):
        yield event(
            [2, 10, 21][i],
            "action_started",
            **EXEC,
            sequence=i + 1,
            action=action.model_dump(mode="json"),
        )
        if i == 0:
            yield home(3, "post_arm")
        if failed and i == 1:
            yield event(
                17,
                "mission_failed",
                **EXEC,
                error="Simulated hold failure",
                recovery_status="landing_confirmed",
                recovery_error_type=None,
            )
            return
        yield event(
            [9, 20, 29][i],
            "action_completed",
            **EXEC,
            sequence=i + 1,
            action_type=action.type.value,
        )
    yield event(30, "mission_completed", **EXEC)


def replay():
    reason = Rejection.APPROVAL_REPLAY
    yield {
        "timestamp_utc": "2026-12-12T14:33:08+00:00",
        "mission_id": str(MISSION.mission_id),
        "event": "mission_rejected",
        "details": dict(
            **EXEC,
            command="run",
            reason_code=reason.code,
            message=reason.message,
            exit_code=reason.exit_code,
            mission_sha256=mission_sha256(MISSION),
        ),
    }


def sample(events, checkpoint=True):
    rows = []
    head = GENESIS
    for event in events:
        line = encode_record(event, head)
        rows.append(line.decode("ascii"))
        head = hashlib.sha256(line).hexdigest()
    trusted = head if checkpoint else None
    checked = verify_audit(io.BytesIO("".join(rows).encode()), trusted)
    return {"rows": rows, "head": checked.head, "checkpoint": checked.checkpoint_line}


def fixtures():
    clean = sample(flight())
    changed = clean["rows"].copy()
    changed[2] = changed[2].replace('"altitude_m": 5.0', '"altitude_m": 8.0')
    try:
        verify_audit(io.BytesIO("".join(changed).encode()), clean["head"])
    except ValueError as error:
        if not str(error).startswith("line 3 "):
            raise
    else:
        raise ValueError("Edited sample unexpectedly passed")
    return [clean, sample(replay(), False), sample(flight(True)), {"rows": changed, "failed": 3}]


def preview(sample):
    """Render one sample in plain HTML for read-only viewers without scripting."""
    records = [json.loads(line) for line in sample["rows"]]
    selected = records[2]
    action = selected["details"]["action"]
    names = {
        "mission_started": "Mission started",
        "mission_completed": "Mission completed",
        "home_check": "Home check",
    }
    events = []
    for i, record in enumerate(records, 1):
        event = record["event"]
        details = record["details"]
        if event.startswith("action_"):
            kind = details.get("action_type") or details["action"]["type"]
            label = ("Landing" if kind == "land" else kind.capitalize()) + " " + event[7:]
        elif event == "home_check":
            label = "Home check · " + details["phase"].replace("_", "-")
        else:
            label = names[event]
        current = ' aria-current="step"' if i == 3 else ""
        events.append(
            f'<div class="row"{current}><span class="node">{i:02}</span>'
            f"<time>{escape(record['timestamp_utc'][11:19])}</time>"
            f'<strong>{escape(label)}</strong><span class="good">✓</span></div>'
        )

    # Escape all content, including string tokens, before adding color.
    def color(match):
        token = match[0]
        kind = (
            "key"
            if match.string[match.end() :].startswith(":")
            else ("string" if token.startswith('"') else "number")
        )
        return f'<span class="{kind}">{token}</span>'

    text = escape(json.dumps(selected, indent=2), quote=False)
    pretty = re.sub(r'"(?:[^"\\]|\\.)*"|[-+0-9.eE]+|true|false|null', color, text)
    timeline = "\n".join(events)
    return f"""<section id="preview">
<div class="title"><h1>Evidence inspector</h1>
<p>Static preview · Open in a browser with JavaScript for all four samples.</p></div>
<div class="panel hero info"><div class="tag">Synthetic mission log</div>
<div class="inline name"><h2>Cascade 07</h2><span class="pill good">Completed</span></div>
<dl class="metrics"><div><dt>Chain integrity</dt><dd class="good">Consistent</dd></div>
<div><dt>Sample checkpoint</dt><dd class="good">Matched</dd></div>
<div><dt>Records</dt><dd>{len(records)}</dd></div><div><dt>Duration</dt><dd>30 s</dd></div></dl>
<p class="caption">Precomputed checks · No authorization granted</p></div>
<div class="grid"><section class="panel events-panel">
<div class="head bar"><h2>Timeline</h2><span class="label">UTC</span></div>
<div class="events">{timeline}</div></section>
<section class="panel"><div class="head bar"><h2>Record details</h2>
<span class="tag">Line 03 / {len(records)}</span></div>
<div class="view"><div class="index">{escape(selected["timestamp_utc"][11:19])} UTC</div>
<h3>Takeoff started</h3>
<p>The recorded request specifies a target altitude of {action["altitude_m"]:g} m above home.</p>
<div class="label">Formatted JSON</div><pre>{pretty}</pre>
</div></section></div></section>"""


if __name__ == "__main__":
    before, rest = HTML.read_text(encoding="utf-8").split("<!-- fixture start -->")
    after = rest.split("<!-- fixture end -->")[1]
    samples = fixtures()
    prefix = before.split("<!-- preview start -->")[0]
    suffix = before.split("<!-- preview end -->")[1]
    before = (
        prefix + "<!-- preview start -->" + preview(samples[0]) + "<!-- preview end -->" + suffix
    )
    data = json.dumps(samples, separators=(",", ":")).replace("<", r"\u003c")
    HTML.write_text(
        before
        + '<!-- fixture start --><script id="samples" type="application/json">'
        + data
        + "</script><!-- fixture end -->"
        + after,
        encoding="utf-8",
    )
    replay_html = HTML.with_name("replay.html")
    marker = '<script id="samples" type="application/json">'
    start, rest = replay_html.read_text(encoding="utf-8").split(marker)
    end = rest.split("</script>", 1)[1]
    replay_html.write_text(
        start + marker + "\n    " + data + "\n  </script>" + end, encoding="utf-8"
    )
