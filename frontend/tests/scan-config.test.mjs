import test from "node:test";
import assert from "node:assert/strict";
import { normalizeScanUrl, scanPresets, toggleScanTool, selectedPipelineStages } from "../lib/scan-config.ts";

test("scan URL accepts a pasted link or bare domain and removes fragments", () => {
  assert.equal(normalizeScanUrl(" example.org/path#section "), "https://example.org/path");
  assert.equal(normalizeScanUrl("http://example.org:8080/"), "http://example.org:8080/");
  for (const value of ["", "http://localhost", "https://user:password@example.org/"]) assert.throws(() => normalizeScanUrl(value));
});
test("quick and standard presets select their advertised tools", () => {
  assert.deepEqual(scanPresets.find(p => p.id === "quick").tools, ["crawler", "nmap", "zap"]);
  assert.equal(scanPresets.find(p => p.id === "standard").tools.length, 5);
});
test("tool dependencies keep crawler required and SQL attached to ZAP", () => {
  assert.deepEqual(toggleScanTool(["crawler"], "crawler"), ["crawler"]);
  assert.deepEqual(toggleScanTool(["crawler"], "sqli"), ["crawler", "zap", "sqli"]);
  assert.deepEqual(toggleScanTool(["crawler", "nmap", "zap", "sqli"], "zap"), ["crawler", "nmap"]);
});

test("directory discovery can be selected independently and is included in standard", () => {
  assert.deepEqual(toggleScanTool(["crawler"], "dir_bruter"), ["crawler", "dir_bruter"]);
  assert.ok(scanPresets.find(p => p.id === "standard").tools.includes("dir_bruter"));
});

test("pipeline shows only selected recorded stages plus mandatory AI", () => {
  const stages = ["crawler", "nmap", "zap", "sqli", "dir_bruter", "ai"].map(id => ({id}));
  const records = {crawler:{status:"complete"},nmap:{status:"unavailable"},zap:{status:"pending"},sqli:{status:"skipped"},dir_bruter:{status:"skipped"},ai:{status:"pending"}};
  assert.deepEqual(selectedPipelineStages(stages, records).map(s=>s.id), ["crawler","nmap","zap","ai"]);
  assert.deepEqual(selectedPipelineStages(stages).map(s=>s.id), ["ai"]);
  assert.deepEqual(selectedPipelineStages(stages, {}, {scan_type:"custom",directory_scan:true}).map(s=>s.id), ["crawler","dir_bruter","ai"]);
  assert.equal(selectedPipelineStages(stages, Object.fromEntries(stages.map(s=>[s.id,{status:"pending"}]))).length, 6);
});
