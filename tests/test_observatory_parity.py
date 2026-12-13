"""Feed the actual offline JS engine and Python verifier identical v1 records."""

import hashlib
import io
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from nightjar.audit_chain import GENESIS, encode_record, verify_audit

INSPECTOR = Path(__file__).resolve().parents[1] / "clients/observatory/inspector.html"
NODE = shutil.which("node")


def make_log(value):
    rows = []
    previous = GENESIS
    for details in [
        {"numeric": [5, 5.0, -0.0, 0.0001, 1e-5, 5e-324, 1e15, 9007199254740991]},
        {
            "__proto__": None,
            "10": True,
            "2": False,
            "\U00010000": "雪\n\t\b\f\r",
            "\ue000": '🦉\x7f"\\',
        },
        {"details": {"record_sha256": value}, "array": [None, "previous_sha256", 1.0]},
    ]:
        record = {
            "mission_id": "409f75f1-78ac-41e1-acfe-e4d8490c618c",
            "event": "action_simulated",
            "timestamp_utc": "2026-12-12T23:59:59.000001+00:00",
            "details": details,
        }
        row = encode_record(record, previous)
        rows.append(row)
        previous = hashlib.sha256(row).hexdigest()
    return b"".join(rows)


@pytest.mark.skipif(not NODE, reason="Node required for cross-runtime verification")
def test_python_browser_parity():
    original = make_log("original")
    rewritten = make_log("rewritten")
    head = verify_audit(io.BytesIO(original)).head
    prefix = hashlib.sha256(original.splitlines(keepends=True)[0]).hexdigest()
    cases = [
        (original, None),
        (original, head),
        (original, prefix),
        (rewritten, None),
        (rewritten, head),
        (rewritten, prefix),
        (original.replace(b"original", b"modified"), prefix),
        (original.replace(b"-0.0", b"0.0"), None),
        (original.replace(b"1e-05", b"1e-5"), None),
        (original.replace(b"\\u96ea", "雪".encode()), None),
        (original.replace(b"\\u96ea", b"\\ud800"), None),
        (original.replace(b"\n", b"\r\n"), None),
    ]
    html = INSPECTOR.read_text(encoding="utf-8")
    engine = html[html.index("// Local evidence parser.") : html.index("// End browser verifier.")]
    driver = r"""
    (async()=>{
      const cases=JSON.parse(require("node:fs").readFileSync(0,"utf8"));
      for(const [text,checkpoint] of cases){
        const result=await verifyLog(parseLog(new TextEncoder().encode(text)),checkpoint);
        console.log(JSON.stringify(result));
      }
    })().catch(error=>{console.error(error);process.exitCode=1});
    """
    result = subprocess.run(
        [
            NODE,
            "-e",
            "const cryptoAPI=require('node:crypto').webcrypto; Object.defineProperty(globalThis,'crypto',{value:cryptoAPI});\n"
            + engine
            + driver,
        ],
        input=json.dumps([(data.decode(), cp or "") for data, cp in cases]),
        capture_output=True,
        text=True,
        timeout=25,
        check=True,
    )
    for (data, checkpoint), line in zip(cases, result.stdout.splitlines(), strict=True):
        js = json.loads(line)
        try:
            reference = verify_audit(io.BytesIO(data), checkpoint)
        except ValueError as error:
            if "checkpoint" in str(error):
                assert js["status"] == "mismatch"
            else:
                assert js["status"] == "broken"
                assert str(error).startswith(f"line {js['line']} ")
        else:
            assert js == {
                "status": "consistent",
                "matched": reference.checkpoint_line,
                "head": reference.head,
            }
