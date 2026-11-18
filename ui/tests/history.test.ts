// History model (ui/src/lib/history.ts). Run: npm --prefix ui test
import assert from "node:assert/strict"
import { test } from "node:test"
import { comparable, compareVerdict, coverageLost, labelOf, type Diff, type ScanRow } from "../src/lib/history.ts"
import type { FindingFull } from "../src/lib/results.ts"

const R = (id: number, started: number, o: Partial<ScanRow> = {}): ScanRow => ({
  id, started, finished: started + 5, target_url: "http://a", source_path: "", profile: "standard", status: "complete", total: 0, counts: {}, ...o,
})
const F = (id: string, severity: FindingFull["severity"]) => ({ id, severity, title: id }) as FindingFull
const D = (o: Partial<Diff> = {}): Diff => ({ old: 1, new: 2, new_findings: [], fixed: [], unchanged: [], severity_changed: [], ...o })

test("comparable: earlier, finished, same target and source, newest first", () => {
  const rows = [
    R(5, 50), R(4, 40, { finished: null }), R(3, 30, { target_url: "http://b" }), R(2, 20), R(1, 10, { source_path: "src" }), R(6, 60),
  ]
  assert.deepEqual(comparable(rows, 5).map((r) => r.id), [2])
  assert.deepEqual(comparable(rows, 2), [])
  assert.deepEqual(comparable(rows, 99), [])
  assert.deepEqual(comparable([R(5, 50), R(2, 20, { status: "failed" }), R(1, 10, { status: "cancelled" })], 5), [])
})

test("labelOf: target, else source, else a placeholder", () => {
  assert.equal(labelOf(R(1, 1)), "http://a")
  assert.equal(labelOf(R(1, 1, { target_url: "", source_path: "C:/src" })), "C:/src")
  assert.equal(labelOf(R(1, 1, { target_url: "" })), "(no target)")
})

test("coverageLost: ran before, broken now", () => {
  const old = [{ tool: "zap", status: "ok" }, { tool: "nuclei", status: "ok" }, { tool: "sqlmap", status: "skipped" }] as never
  const now = [{ tool: "zap", status: "timeout" }, { tool: "nuclei", status: "ok" }, { tool: "sqlmap", status: "missing" }] as never
  assert.deepEqual(coverageLost(old, now), ["zap"])
  assert.deepEqual(coverageLost(undefined, undefined), [])
  // a tool that is simply absent now (Quick after Standard) counts too; a scan with no tool list proves nothing
  assert.deepEqual(coverageLost(old, [{ tool: "zap", status: "ok" }] as never), ["nuclei"])
  assert.deepEqual(coverageLost(old, []), [])
})

test("verdict: worst new severity decides, with plural", () => {
  const v = compareVerdict(D({ new_findings: [F("a", "Low"), F("b", "Critical")], fixed: [F("c", "High")] }), { status: "complete" }, [])
  assert.equal(v.level, "danger")
  assert.equal(v.text, "2 new findings, worst Critical. 1 fixed.")
  assert.equal(compareVerdict(D({ new_findings: [F("a", "Medium")] }), { status: "complete" }, []).text, "1 new finding, worst Medium. 0 fixed.")
})

test("verdict: an escalation counts as new risk; a de-escalation does not", () => {
  const up = D({ severity_changed: [{ id: "a", from: "High", to: "Critical", title: "a" }] })
  const v = compareVerdict(up, { status: "complete" }, [])
  assert.equal(v.level, "danger")
  assert.equal(v.text, "1 got worse, worst Critical. 0 fixed.")
  const down = D({ severity_changed: [{ id: "a", from: "High", to: "Low", title: "a" }] })
  assert.equal(compareVerdict(down, { status: "complete" }, []).level, "info")
})

test("verdict: new findings after a partial scan or a lost tool call the fixed ones 'gone'", () => {
  const d = D({ new_findings: [F("a", "High")], fixed: [F("c", "Low")] })
  assert.equal(compareVerdict(d, { status: "cancelled" }, []).text, "1 new finding, worst High. 1 gone, maybe only unscanned.")
  assert.equal(compareVerdict(d, { status: "complete" }, ["zap"]).text, "1 new finding, worst High. 1 gone, maybe only unscanned.")
})

test("verdict: fixed is not trusted after a partial scan or a lost tool", () => {
  const fixed = D({ fixed: [F("c", "High")] })
  assert.equal(compareVerdict(fixed, { status: "complete" }, []).level, "safe")
  assert.equal(compareVerdict(fixed, { status: "cancelled" }, []).level, "caution")
  assert.equal(compareVerdict(fixed, { status: "complete" }, ["zap"]).level, "caution")
  assert.equal(compareVerdict(D(), { status: "complete" }, []).level, "info")
  assert.equal(compareVerdict(D(), { status: "failed" }, []).level, "caution")
})
