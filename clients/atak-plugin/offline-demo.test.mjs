import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const html = readFileSync(new URL("offline-demo.html", import.meta.url), "utf8");
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const warning = "SAMPLE ONLY · No authorization granted · No execution available";
const unavailable = "SAMPLE · Error: Validation unavailable — The check returned no usable result.";

function viewer() {
  const output = { textContent: "" };
  let onChange;
  const picker = {
    value: "clear",
    addEventListener(event, callback) {
      assert.equal(event, "change");
      onChange = callback;
    },
  };
  const context = { document: { getElementById: id => ({sample: picker, result: output})[id] } };
  runInNewContext(script, context);
  return { context, output, select(value) { picker.value = value; onChange(); } };
}

test("persistent warning sits outside the result and the only control is the labeled sample picker", () => {
  assert.equal(html.match(/<header><strong>([^<]+)<\/strong><\/header>/)[1], warning);
  assert.equal(html.match(/<label for="sample">([^<]+)<\/label>/)[1], "Choose a sample");
  assert.deepEqual(html.match(/<(button|input|select|textarea|a|form|iframe)\b/gi), ["<select"]);
  assert.ok(html.includes('<option value="clear">Report export: Fits the example rules</option>'));
  assert.match(html, /<output[^>]+aria-live="polite"[^>]+aria-atomic="true"/);
});

test("demo document forbids network connections and loads no external resources", () => {
  assert.match(html, /default-src 'none'/);
  assert.match(html, /connect-src 'none'/);
  assert.doesNotMatch(html, /\b(?:src|href)\s*=/i);
});

test("picker replaces the previous result with explicit text for every sample", () => {
  const v = viewer();
  assert.equal(v.output.textContent, "SAMPLE · Fits the example rules. No permission to act. The fictional request named a report type the example allows.");
  v.select("unavailable");
  assert.equal(v.output.textContent, unavailable);
  v.select("rejected");
  assert.equal(v.output.textContent, "SAMPLE · Sample rejected — The fictional export requested a report that the example’s policy doesn’t allow.");
  v.select("clear");
  assert.equal(v.output.textContent, "SAMPLE · Fits the example rules. No permission to act. The fictional request named a report type the example allows.");
  v.select("not-a-sample");
  assert.equal(v.output.textContent, unavailable);
});

test("invalid, missing, or unrecognized sample data does not display a finding", () => {
  const { context } = viewer();
  for (const raw of [undefined, "{", "{}", "null", "[]", '{"status":"unknown"}', '{"status":null}', '{"status":"clear","extra":true}']) {
    assert.equal(context.sampleLabel(raw), unavailable);
  }
});

test("policy-check guidance and the no-result fallback are present before JavaScript runs", () => {
  assert.match(html, /does not give anyone permission to act/);
  assert.ok(html.includes(unavailable + "</output>"));
});
