// "Copy fix prompt" template (ui/src/lib/fixPrompt.ts). No earlier test file covers it. Run: npm --prefix ui test
import assert from "node:assert/strict"
import { test } from "node:test"
import { fixPrompt } from "../src/lib/fixPrompt.ts"
import type { FindingFull } from "../src/lib/results.ts"

const F = (o: Partial<FindingFull> = {}): FindingFull => ({
  id: "SA-1", severity: "High", title: "SQL injection", description: null, remediation: null, evidence: null, location: null,
  file_path: null, line_number: null, endpoint: null, method: null, scanner_name: "sast", rule_id: null, owasp_category: null,
  tool_source: ["bandit"], references: null, cve_ids: null, cwe_ids: null, cvss_score: null, ...o,
})

test("prompt holds the finding's fields", () => {
  const p = fixPrompt(F({ file_path: "app/db.py", line_number: 12, rule_id: "B608", cwe_ids: ["CWE-89"], remediation: "Use parameters.", description: "Query built from input." }), false)
  for (const s of ["Title: SQL injection", "Severity: High", "Location: app/db.py:12", "Found by: bandit", "Rule: B608", "CWE-89", "Use parameters.", "Query built from input."]) {
    assert.ok(p.includes(s), s)
  }
})

test("missing fields are left out, not printed as null", () => {
  const p = fixPrompt(F(), false)
  assert.ok(!p.includes("null") && !p.includes("undefined") && !p.includes("Rule:") && !p.includes("Location:") && !p.includes("Evidence"))
})

test("evidence only when asked, and capped", () => {
  const f = F({ evidence: "SECRET=abc" + "x".repeat(5000) })
  assert.ok(!fixPrompt(f, false).includes("SECRET"))
  const p = fixPrompt(f, true)
  assert.ok(p.includes("SECRET=abc"))
  assert.ok(p.length < 5000)
})
