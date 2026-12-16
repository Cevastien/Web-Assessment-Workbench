import test from "node:test";
import assert from "node:assert/strict";
import {owasp2025,suggestedOwasp} from "../lib/owasp.ts";
test("OWASP mapping keeps unknown observations unmapped",()=>{
  assert.equal(owasp2025.length,10);
  assert.equal(suggestedOwasp("SQL Injection"),"A05");
  assert.equal(suggestedOwasp("Content Security Policy (CSP) Header Not Set"),"A02");
  assert.equal(suggestedOwasp("Open TCP port 443"),null);
});
