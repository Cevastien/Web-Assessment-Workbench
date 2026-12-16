// Run with Node 22.18+ using node --test tests/assessment-stats.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { effectiveSeverity, indexAssessments, summarizeFindings } from "../lib/assessment-stats.ts";

const scans = [
  { id: "a", status: "complete", findings_count: 33 },
  { id: "b", status: "complete" },
];

test("a cancelled crawler is incomplete even when it has no findings", () => {
  const result = indexAssessments([{ id: "cancelled", status: "cancelled" }], []);
  assert.equal(result.get("cancelled").status, "Failed");
});
const original = {
  scan_id: "a", scanner_severity: "high", verification: "needs_review",
  ai_analysis: { result: { suggested_severity: "low" } },
};

test("current findings replace old totals through import, severity adjustment, confirmation, retest and deletion", () => {
  const report = (rows) => indexAssessments(scans, rows).get("a");
  const second = { scan_id: "b", scanner_severity: "info" };
  assert.equal(report([]).total, 0);
  const added = report([original, second]);
  assert.equal(added.total, 1);
  assert.equal(added.status, "Needs Review");
  assert.equal(added.criticalHigh, 1);
  const revised = { ...original, severity_override: "Medium", verification: "confirmed" };
  assert.equal(report([revised]).criticalHigh, 0);
  assert.equal(report([revised]).status, "Completed");
  assert.equal(report([revised]).solved, 0);
  const passed = { ...revised, retest_status: "passed" };
  assert.equal(report([passed]).solved, 1);
  assert.equal(report([{ ...passed, verification: "rejected" }]).solved, 0);
  assert.equal(report([second]).total, 0);
  assert.equal(indexAssessments([scans[1]], [original, second]).has("a"), false);
});

test("API outputs are authoritative and older rows preserve risk aliases and missing values", () => {
  assert.equal(effectiveSeverity({ ...original, effective_severity: "critical" }), "critical");
  assert.equal(effectiveSeverity({ ...original, assessor_severity: "info" }), "informational");
  assert.equal(effectiveSeverity({ scanner_severity: "unknown", risk_level: "medium" }), "medium");
  const stats = summarizeFindings([{}, { scanner_severity: "critical-high" }, { scanner_severity: "Info" }]);
  assert.equal(stats.needsReview, 3);
  assert.equal(stats.severity.critical, 1);
  assert.equal(stats.severity.informational, 1);
  assert.equal(stats.severity.unknown, 1);
  assert.equal(Object.values(stats.severity).reduce((sum, n) => sum + n), stats.total);
});

test("a focused review counts once even with multiple sections, without confirming the finding", () => {
  const rows = [
    { scan_id: "a", ai_review_sections: { explain: { summary: "Summary" }, check: { summary: "Steps" } } },
    { scan_id: "a", ai_analysis: { result: {} }, ai_review_sections: { fix: { summary: " " } } },
    { scan_id: "a", ai_reviewed: true, verification: "rejected" },
  ];
  const stats = indexAssessments(scans, rows).get("a");
  assert.equal(stats.analyzed, 2);
  assert.equal(stats.awaitingDecision, 1);
  assert.equal(stats.confirmed, 0);
  assert.equal(stats.aiStatus, "2 / 3 analyzed");
  assert.equal(indexAssessments(scans, []).get("b").aiStatus, "No findings");
});

test("loading or failed scans retain their actual status even with no findings", () => {
  const index = indexAssessments([{ id: "a", status: "running" }, { id: "b", status: "failed" }], []);
  assert.equal(index.get("a").status, "Processing");
  assert.equal(index.get("b").status, "Failed");
});
