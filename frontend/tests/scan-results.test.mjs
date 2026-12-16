import test from "node:test";
import assert from "node:assert/strict";
import { scanResults } from "../lib/scan-results.ts";

const finding = (id, scan, severity, extra = {}) => ({ id, scan_id: scan, title: "Missing header", category: "Misconfiguration", url: `https://example.test/${id}`, scanner_severity: severity, verification: "needs_review", ...extra });
test("results keep repeated runs on the same website separate", () => {
  const rows = [finding("a", "first", "high"), finding("b", "second", "critical"), finding("c", "first", "high")];
  const first = scanResults("first", rows);
  assert.equal(first.summary.total, 2);
  assert.equal(first.summary.severity.critical, 0);
  assert.equal(first.groups.length, 1);
  assert.deepEqual(first.groups[0].rows.map(row => row.id), ["a", "c"]);
  assert.equal(scanResults("second", rows).summary.severity.critical, 1);
});
test("group counts preserve every observation and effective assessor severity", () => {
  const rows = [finding("a", "scan", "high"), finding("b", "scan", "high", { assessor_severity: "low", verification: "confirmed" }), finding("c", "scan", "info")];
  const result = scanResults("scan", rows);
  assert.equal(result.groups.length, 3);
  assert.equal(result.summary.confirmed, 1);
  assert.equal(result.summary.severity.low, 1);
  assert.equal(result.summary.severity.informational, 1);
  assert.equal(result.groups.reduce((total, group) => total + group.rows.length, 0), 3);
  assert.equal(scanResults("missing", rows).summary.total, 0);
});
