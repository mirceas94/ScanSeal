// Live scan reducer. Run: npm --prefix ui test
import assert from "node:assert/strict"
import { test } from "node:test"
import { applyBatch, clock, countsOf, duration, emptyLive, LOG_CAP, worstOf, type ScanEvent } from "../src/lib/live.ts"

const T0 = 1_700_000_000
const ev = (type: string, o: Partial<ScanEvent> = {}): ScanEvent => ({ type, ts: T0, elapsed: 0, overall: 0, ...o })
const finding = (id: string, severity: string, o: Record<string, unknown> = {}) =>
  ev("finding", { data: { id, severity, title: `t-${id}`, location: "/x", tool_source: ["zap"], ...o } })
const indexed = (evs: ScanEvent[], from = 0): [number, ScanEvent][] => evs.map((e, i) => [from + i, e])

const SCAN: ScanEvent[] = [
  ev("log", { message: "Profile: quick" }),
  ev("plan", { data: { phases: [{ key: "network", label: "Network Reconnaissance" }, { key: "dast", label: "DAST" }] } }),
  ev("phase_started", { phase: "network", message: "Network Reconnaissance: headers" }),
  ev("progress", { phase: "network", pct: 50, overall: 10, eta_seconds: 90, tool: "nmap", tool_pct: null }),
  finding("a", "Medium"),
  ev("tool_status", { tool: "nmap", data: { tool: "nmap", status: "ok", findings: 1, detail: "" } }),
  ev("phase_done", { phase: "network", overall: 20, data: { findings: 1 } }),
]

test("plan lists every phase as waiting before the first one starts", () => {
  const s = applyBatch(emptyLive(), indexed(SCAN.slice(0, 2)))
  assert.deepEqual(s.phases.map((p) => [p.key, p.label, p.state]), [
    ["network", "Network Reconnaissance", "pending"],
    ["dast", "DAST", "pending"],
  ])
})

test("a replay that overlaps what is shown changes nothing (reconnect, double socket)", () => {
  const once = applyBatch(emptyLive(), indexed(SCAN))
  assert.equal(once.count, SCAN.length)
  assert.equal(applyBatch(once, indexed(SCAN)), once) // full duplicate replay: same object, no re-render
  const overlap = applyBatch(once, indexed([...SCAN.slice(5), finding("b", "High")], 5))
  assert.equal(overlap.count, SCAN.length + 1)
  assert.equal(overlap.findings.length, 2)
  assert.equal(overlap.log.filter((l) => l.message === "Profile: quick").length, 1)
})

test("a gap is not applied: an event past the expected index waits for its predecessors", () => {
  const s = applyBatch(emptyLive(), [[1, SCAN[1]]])
  assert.equal(s.count, 0)
  assert.equal(s.phases.length, 0)
})

test("phases and tools: running, per-tool progress without a percentage, done", () => {
  const mid = applyBatch(emptyLive(), indexed(SCAN.slice(0, 4)))
  assert.equal(mid.phases[0].state, "running")
  assert.equal(mid.phases[0].pct, 50)
  assert.equal(mid.overall, 10)
  assert.deepEqual([mid.tools[0].tool, mid.tools[0].phase, mid.tools[0].pct, mid.tools[0].status], ["nmap", "network", null, "running"])
  const done = applyBatch(mid, indexed(SCAN.slice(4), 4))
  assert.deepEqual([done.tools[0].status, done.tools[0].pct, done.tools[0].findings], ["ok", 100, 1])
  assert.deepEqual([done.phases[0].state, done.phases[0].findings], ["done", 1])
})

test("finding_updated replaces the row and can change the severity count", () => {
  let s = applyBatch(emptyLive(), indexed([finding("a", "Low"), finding("b", "Info")]))
  assert.deepEqual(countsOf(s), { Critical: 0, High: 0, Medium: 0, Low: 1, Info: 1 })
  s = applyBatch(s, [[2, { ...finding("a", "Critical"), type: "finding_updated" }]])
  assert.equal(s.findings.length, 2)
  assert.equal(s.findings[0].severity, "Critical")
  assert.deepEqual(countsOf(s), { Critical: 1, High: 0, Medium: 0, Low: 0, Info: 1 })
  assert.equal(worstOf(countsOf(s)), "Critical")
  assert.equal(worstOf(countsOf(emptyLive())), null)
})

test("an error before phase_done marks the phase as done with errors", () => {
  const s = applyBatch(emptyLive(), indexed([
    ev("phase_started", { phase: "sast" }),
    ev("error", { message: "Static Code Analysis failed: boom" }),
    ev("phase_done", { phase: "sast", data: { findings: 0 } }),
  ]))
  assert.equal(s.phases[0].state, "errors")
  assert.deepEqual(s.phases[0].errors, ["Static Code Analysis failed: boom"])
})

test("a failed tool is logged; unknown severities count as Info", () => {
  const s = applyBatch(emptyLive(), indexed([
    ev("tool_status", { tool: "nuclei", data: { tool: "nuclei", status: "timeout", findings: 0, detail: "after 600 s" } }),
    finding("z", "Weird"),
  ]))
  assert.equal(s.tools[0].status, "timeout")
  assert.deepEqual([s.log.at(-1)!.tool, s.log.at(-1)!.message], ["nuclei", "timeout - after 600 s"])
  assert.equal(s.findings[0].severity, "Info")
})

test("end sets the final state and history id without taking an index", () => {
  let s = applyBatch(emptyLive(), indexed([ev("cancelled", { message: "Cancelled - 0 findings kept" })]))
  assert.equal(s.state, "cancelled")
  s = applyBatch(s, [[-1, { type: "end", state: "cancelled", history_id: 7 }]])
  assert.deepEqual([s.ended, s.historyId, s.count], [true, 7, 1])
  const failed = applyBatch(emptyLive(), indexed([ev("failed", { message: "RuntimeError: x" })]))
  assert.deepEqual([failed.state, failed.error], ["failed", "RuntimeError: x"])
  const complete = applyBatch(emptyLive(), indexed([ev("complete", { overall: 100 })]))
  assert.equal(complete.overall, 100)
})

test("the log is capped", () => {
  const many = Array.from({ length: LOG_CAP + 5 }, (_, i) => ev("log", { message: `l${i}` }))
  const s = applyBatch(emptyLive(), indexed(many))
  assert.equal(s.log.length, LOG_CAP)
  assert.equal(s.log[0].message, "l5")
})

test("the clock advances locally; time left grows while progress stalls and never reaches 0 early", () => {
  const s = applyBatch(emptyLive(), indexed([ev("progress", { elapsed: 30, overall: 25 })]))
  assert.deepEqual(clock(s, (T0 + 10) * 1000), { elapsed: 40, eta: 120 }) // 40 s * 75 / 25
  assert.deepEqual(clock(s, (T0 + 70) * 1000), { elapsed: 100, eta: 300 }) // stalled: grows
  const done = applyBatch(s, indexed([ev("complete", { elapsed: 31, ts: T0 + 1 })], 1))
  assert.deepEqual(clock(done, (T0 + 500) * 1000), { elapsed: 31, eta: null })
  const early = applyBatch(emptyLive(), indexed([ev("progress", { elapsed: 5, overall: 2 })]))
  assert.equal(clock(early, T0 * 1000).eta, null) // under 3%: estimating
})

test("durations read as h/min/s", () => {
  assert.equal(duration(5), "5 s")
  assert.equal(duration(65), "1 min 05 s")
  assert.equal(duration(3725), "1 h 02 min")
})

test("engine log records ok tools, phase completion, and progress milestones without ticker spam", () => {
  const s = applyBatch(
    emptyLive(),
    indexed([
      ev("phase_started", { phase: "dast", message: "Dynamic Application Security Testing" }),
      ev("progress", { phase: "dast", tool: "zap", message: "Starting ZAP daemon..." }),
      ev("progress", { phase: "dast", tool: "zap", message: "Starting ZAP daemon..." }), // duplicate ignored
      ev("progress", { phase: "dast", tool: "nuclei", message: "nuclei: running (4 s)" }), // ticker ignored
      ev("progress", { phase: "dast", tool: "zap", message: "ZAP spider: 12%" }), // noisy intermediate % ignored
      ev("progress", { phase: "dast", tool: "zap", message: "ZAP spider: 50%" }), // milestone kept
      ev("tool_status", { phase: "dast", tool: "zap", data: { tool: "zap", status: "ok", findings: 3, detail: "" } }),
      ev("tool_status", { phase: "dast", tool: "sqlmap", data: { tool: "sqlmap", status: "failed", findings: 0, detail: "boom" } }),
      ev("phase_done", { phase: "dast", data: { findings: 3 } }),
    ]),
  )
  const msgs = s.log.map((l) => [l.tool, l.level, l.message])
  assert.deepEqual(msgs, [
    ["", "info", "Dynamic Application Security Testing"],
    ["zap", "info", "Starting ZAP daemon..."],
    ["zap", "info", "ZAP spider: 50%"],
    ["zap", "ok", "ok — 3 findings"],
    ["sqlmap", "error", "failed - boom"],
    ["", "ok", "Stage done: Dynamic Application Security Testing — 3 new findings"],
  ])
})
