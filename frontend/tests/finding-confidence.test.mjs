import test from "node:test";
import assert from "node:assert/strict";
import {scannerConfidence} from "../lib/finding-confidence.ts";
test("uses recorded scanner levels, including zero, without creating probabilities",()=>{
  for(const [code,label] of [[0,"False positive"],[1,"Low"],[2,"Medium"],[3,"High"],[4,"Scanner-confirmed"]]) {
    assert.equal(scannerConfidence({scanner_observation:{confidence:code}}),label);
    assert.equal(scannerConfidence({scanner_observation:{confidence:String(code)}}),label);
  }
  assert.equal(scannerConfidence({scanner_observation:{confidence:" HIGH "}}),"High");
});
test("missing and invalid values stay unreported regardless of AI or assessor state",()=>{
  for(const value of [undefined,null,"",false,{},99,"75%","unverified"])assert.equal(scannerConfidence({scanner_observation:{confidence:value}}),"Not reported");
  assert.equal(scannerConfidence({verification:"confirmed",ai_analysis:{result:{detection_confidence:"High"}}}),"Not reported");
  assert.equal(scannerConfidence({}),"Not reported");
});
