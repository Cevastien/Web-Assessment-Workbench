import test from "node:test";
import assert from "node:assert/strict";
import {scannerConfidence,findingAiConfidence} from "../lib/finding-confidence.ts";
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

test("AI percentages require a valid stored estimate and keep its provenance",()=>{
  const report={ai_confidence:{status:"complete",provider:"Groq",model:"test-model",estimates:{a:{percent:0,reason:"No support in recorded evidence",shared_observations:2}}}};
  assert.equal(findingAiConfidence({id:"a"},report).percent,0);
  assert.equal(findingAiConfidence({id:"a"},report).model,"test-model");
  assert.equal(findingAiConfidence({id:"b"},report),undefined);
  for(const percent of [-1,101,NaN,Infinity,75.5])assert.equal(findingAiConfidence({id:"a"},{ai_confidence:{status:"complete",estimates:{a:{percent,reason:"Invalid"}}}}),undefined);
  assert.equal(findingAiConfidence({id:"a",scanner_observation:{confidence:3}},{}),undefined);
});
