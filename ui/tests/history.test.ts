// History model (ui/src/lib/history.ts). Run: npm --prefix ui test
import assert from "node:assert/strict"
import { test } from "node:test"
import {
  buildDiffItems, comparable, compareVerdict, coverageLost, diffCounts, filterDiffItems, filterScanRows, filterScansByProject,
  groupScansForSwitcher, labelOf, type Diff, type ScanRow,
} from "../src/lib/history.ts"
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

test("buildDiffItems: pairs severity_changed with full findings, deduplicates unchanged, orders New -> Changed -> Fixed -> Unchanged", () => {
  const fNew = { ...F("n1", "High"), title: "SQLi", endpoint: "/login" }
  const fChgUp = { ...F("c1", "Critical"), title: "Auth bypass", location: "auth.py:12" }
  const fChgDown = { ...F("c2", "Low"), title: "Header note", location: "app.py:4" }
  const fFixed = { ...F("fx1", "Medium"), title: "Old XSS" }
  const fSame = { ...F("s1", "Info"), title: "Banner" }
  const diff = D({
    new_findings: [fNew],
    fixed: [fFixed],
    unchanged: [fChgUp, fChgDown, fSame],
    severity_changed: [
      { id: "c2", from: "Medium", to: "Low", title: "Header note" },
      { id: "c1", from: "High", to: "Critical", title: "Auth bypass" },
      { id: "c3", from: "Low", to: "Medium", title: "Synthetic changed" },
    ],
  })

  const items = buildDiffItems(diff, 20, 10)
  assert.deepEqual(
    items.map((i) => [i.kind, i.finding.id, i.scanId]),
    [
      ["new", "n1", 20],
      ["changed", "c1", 20], // escalation sorted before de-escalation
      ["changed", "c3", 20], // escalation (fallback finding)
      ["changed", "c2", 20], // de-escalation
      ["fixed", "fx1", 10],  // fixed points at baseline scanId
      ["unchanged", "s1", 20],
    ],
  )
  // Full finding payload preserved for matched severity_changed row
  assert.equal(items[1].finding.location, "auth.py:12")
  assert.equal(items[1].fromSeverity, "High")
  assert.equal(items[1].toSeverity, "Critical")
  assert.deepEqual(diffCounts(items), { all: 6, new: 1, changed: 3, fixed: 1, unchanged: 1 })
})

test("filterDiffItems: filters by delta kind, severity (including from/to on changed), and text query", () => {
  const diff = D({
    new_findings: [{ ...F("n1", "High"), title: "Reflected XSS", cwe_ids: ["CWE-79"] }],
    fixed: [{ ...F("fx1", "Low"), title: "Cookie flag" }],
    unchanged: [{ ...F("c1", "Critical"), title: "JWT secret", scanner_name: "gitleaks" }],
    severity_changed: [{ id: "c1", from: "Medium", to: "Critical", title: "JWT secret" }],
  })
  const items = buildDiffItems(diff, 2, 1)

  assert.deepEqual(filterDiffItems(items, "new", [], "").map((i) => i.finding.id), ["n1"])
  assert.deepEqual(filterDiffItems(items, "fixed", [], "").map((i) => i.finding.id), ["fx1"])
  // Filtering by Medium catches the changed item whose fromSeverity was Medium
  assert.deepEqual(filterDiffItems(items, "all", ["Medium"], "").map((i) => i.finding.id), ["c1"])
  // Query searches CWE and scanner name
  assert.deepEqual(filterDiffItems(items, "all", [], "cwe-79").map((i) => i.finding.id), ["n1"])
  assert.deepEqual(filterDiffItems(items, "all", [], "gitleaks").map((i) => i.finding.id), ["c1"])
})

test("filterScanRows and groupScansForSwitcher: search archive and group same target first", () => {
  const rows = [
    R(1, 10, { target_url: "https://a.example", profile: "quick" }),
    R(2, 20, { target_url: "https://b.example", profile: "standard" }),
    R(3, 30, { target_url: "https://a.example", profile: "deep" }),
  ]
  assert.deepEqual(filterScanRows(rows, "#2").map((r) => r.id), [2])
  assert.deepEqual(filterScanRows(rows, "deep").map((r) => r.id), [3])
  assert.deepEqual(filterScanRows(rows, "a.example").map((r) => r.id), [1, 3])

  const grouped = groupScansForSwitcher(rows, rows[2])
  assert.deepEqual(grouped.sameTarget.map((r) => r.id), [3, 1])
  assert.deepEqual(grouped.other.map((r) => r.id), [2])
})

test("filterScansByProject: all rows for null, otherwise only matching project_id", () => {
  const rows = [
    R(1, 10, { project_id: 5 }),
    R(2, 20, { project_id: null }),
    R(3, 30, { project_id: 7 }),
    R(4, 40),
  ]
  assert.deepEqual(filterScansByProject(rows, null).map((r) => r.id), [1, 2, 3, 4])
  assert.deepEqual(filterScansByProject(rows, 5).map((r) => r.id), [1])
  assert.deepEqual(filterScansByProject(rows, 99), [])
})
