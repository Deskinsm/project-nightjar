import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const html = readFileSync(new URL("inspector.html", import.meta.url), "utf8");
const source = html
  .split("// Local evidence parser.")[1]
  .split("\n")
  .slice(1)
  .join("\n")
  .split("// End local evidence parser.")[0];
const parse = runInNewContext(source + "\nparseLog", { TextDecoder });
const samples = JSON.parse(
  html
    .split('<script id="samples" type="application/json">')[1]
    .split("</script>")[0],
);
const bytes = (text) => new TextEncoder().encode(text);
const read = (text) => parse(bytes(text));
const row = JSON.parse(samples[0].rows[0]);
const legacy = {
  timestamp_utc: row.timestamp_utc,
  event: row.event,
  mission_id: row.mission_id,
  details: {},
};
const line = (overrides = {}) =>
  JSON.stringify({ ...legacy, ...overrides }) + "\n";

test("retains original lines, including altered records, without importing sample verdicts", () => {
  for (const sample of samples) {
    const imported = read(sample.rows.join(""));
    assert.deepEqual([...imported.lines], sample.rows);
    assert.equal(imported.chained, true);
    assert.equal(imported.data.length, sample.rows.length);
    for (const field of ["failed", "head", "checkpoint", "verified"])
      assert.ok(!(field in imported));
  }
});

test("supports legacy CRLF, simulated actions, and inert strings", () => {
  const text = line({
    event: "action_simulated",
    details: { message: '雪 "x" : <img src=x> \n' },
  }).replace(/\n$/, "\r\n");
  assert.equal(read(text).lines[0], text);
  assert.equal(read(text).chained, false);
});

test("rejection ledgers permit multiple mission IDs and null", () => {
  const item = JSON.parse(samples[1].rows[0]);
  const text = [
    item.mission_id,
    null,
    JSON.parse(samples[2].rows[0]).mission_id,
  ]
    .map((mission_id) =>
      line({ event: item.event, details: item.details, mission_id }),
    )
    .join("");
  assert.equal(read(text).ledger, true);
  assert.equal(read(text).data.length, 3);
});

test("refuses mixed histories and incomplete chain shapes", () => {
  assert.throws(
    () => read(samples[0].rows[0] + samples[1].rows[0]),
    /Line 2: mixed/,
  );
  assert.throws(
    () => read(samples[0].rows[0] + samples[2].rows[0]),
    /Line 2: mixed/,
  );
  assert.throws(() => read(line() + samples[0].rows[0]), /Line 2: mixed/);
  assert.throws(() => read(line({ chain_version: "unknown" })), /chain fields/);
  assert.throws(() => read(line({ event: "mission_rejected" })), /reason code/);
});

test("rejects malformed, truncated, ambiguous and out-of-range records", () => {
  assert.throws(() => read(""), /empty/);
  assert.throws(() => read(line() + "{"), /Line 2: missing final newline/);
  assert.throws(() => read(line() + "\n"), /Line 2/);
  assert.throws(() => parse(Uint8Array.of(0xff, 10)), /UTF-8/);
  assert.throws(
    () => read(line().replace("{}", '{"key":0,"\\u006bey":1}')),
    /duplicate/,
  );
  assert.throws(
    () => read(line({ timestamp_utc: "2026-02-31T12:00:00Z" })),
    /timestamp/,
  );
  assert.throws(() => read(line({ mission_id: null })), /mission ID/);
  assert.throws(() => read(line({ details: [] })), /details/);
  assert.throws(() => read(line().replace("{}", '{"key":1e400}')), /range/);
});

test("bounds file sizes, record counts, depth and complexity", () => {
  assert.throws(() => parse(new Uint8Array(8 * 1024 * 1024 + 1)), /8 MiB/);
  assert.throws(() => read("x".repeat(1024 * 1024) + "\n"), /1 MiB/);
  assert.throws(() => read(line().repeat(5001)), /Line 5001/);
  assert.throws(
    () =>
      read(
        line().replace("{}", '{"a":' + "[".repeat(32) + "]".repeat(32) + "}"),
      ),
    /nesting/,
  );
  assert.throws(
    () => read(line({ details: { large: Array(11000).fill(1) } })),
    /complex/,
  );
});

const implementation = html.slice(
  html.indexOf("// Browser verifier."),
  html.indexOf("// End browser verifier."),
);
const buildVerifier = (crypto) =>
  runInNewContext(implementation + "\nverifyLog", { TextEncoder, crypto });
const verify = buildVerifier(webcrypto);
const complete = read(samples[0].rows.join(""));

test("Web Crypto reproduces Python heads for every intact example", async () => {
  for (const sample of samples.slice(0, 3)) {
    const result = await verify(read(sample.rows.join("")), sample.head);
    assert.equal(result.status, "consistent");
    assert.equal(result.head, sample.head);
    assert.equal(result.matched, sample.rows.length);
  }
});
test("detects first edited line, deletion, ordering and noncanonical bytes", async () => {
  const [a, b, c] = complete.lines;
  for (const [rows, line] of [
    [samples[3].rows, 3],
    [[a, c], 2],
    [[b, a], 1],
    [[a, b, b], 3],
    [[a, b, c.replace("5.0", "5")], 3],
    [[a.replace("\n", "\r\n")], 1],
    [[a.replace("{", '{ "extra": 1, ')], 1],
  ]) {
    const result = await verify(read(rows.join("")));
    assert.equal(result.status, "broken");
    assert.equal(result.line, line);
  }
});
test("prefix growth, truncation, and mismatched or invalid checkpoints", async () => {
  const prefix = read(complete.lines.slice(0, 3).join(""));
  const first = await verify(prefix);
  assert.equal(first.matched, null);
  assert.equal((await verify(complete, first.head)).matched, 3);
  assert.equal((await verify(prefix, samples[0].head)).status, "mismatch");
  assert.equal((await verify(complete, " ")).status, "invalid");
  assert.equal(
    (await verify(complete, "0".repeat(64) + "extra")).status,
    "invalid",
  );
});
test("legacy, unavailable crypto and cancellation never pass", async () => {
  assert.equal((await verify(read(line()))).status, "legacy");
  assert.equal(
    (await buildVerifier(undefined)(complete)).status,
    "unavailable",
  );
  assert.equal((await verify(complete, "", () => false)).status, "cancelled");
});
