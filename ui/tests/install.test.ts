import assert from "node:assert/strict"
import { test } from "node:test"
import type { InstallState } from "../src/lib/install.ts"
import { installProgress } from "../src/lib/installProgress.ts"

const q = (...states: string[]): InstallState => ({
  state: states.some((s) => s === "running" || s === "waiting") ? "running" : states.includes("failed") ? "failed" : "done",
  queue: states.map((state, i) => ({ tool: `t${i}`, state: state as "done", output: "" })),
})

test("a batch counts finished tools, not the one still running", () => {
  const p = installProgress(q("done", "running", "waiting", "waiting"))
  assert.deepEqual([p.total, p.finished, p.failed, p.current, p.percent, p.indeterminate], [4, 1, 0, "t1", 25, false])
})

test("failed tools count as finished and are counted apart", () => {
  const p = installProgress(q("done", "failed", "done"))
  assert.deepEqual([p.finished, p.failed, p.percent, p.current], [3, 1, 100, ""])
})

test("the first tool has no percentage yet: indeterminate", () => {
  assert.equal(installProgress(q("running", "waiting")).indeterminate, true)
  assert.equal(installProgress(q("running", "waiting")).percent, 0)
})

test("a single install has no queue: indeterminate while it runs, full when it ends", () => {
  const run = installProgress({ state: "running", tool: "trivy" })
  assert.deepEqual([run.total, run.finished, run.current, run.indeterminate], [1, 0, "trivy", true])
  assert.equal(installProgress({ state: "done", tool: "trivy" }).percent, 100)
  assert.equal(installProgress({ state: "failed", tool: "trivy" }).failed, 1)
  assert.equal(installProgress({ state: "idle" }).percent, 0)
})
