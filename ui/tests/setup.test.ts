import assert from "node:assert/strict"
import { test } from "node:test"
import type { ToolInfo } from "../src/lib/scan.ts"
import { defaultPicks, needsSetup, planSetup } from "../src/lib/setup.ts"

const tool = (name: string, o: Partial<ToolInfo> = {}): ToolInfo => ({
  name,
  title: name.toUpperCase(),
  purpose: `${name} purpose`,
  phase: "sast",
  tier: "A",
  active: false,
  installed: false,
  version: "",
  hint: { method: "winget", command: `winget install ${name}`, target: name },
  in_scan: true,
  switchable: true,
  opt_in: false,
  defaults: {},
  ...o,
})

test("missing tools with a winget target are one-click, installed and non-scan tools are ignored", () => {
  const plan = planSetup([tool("trivy"), tool("gitleaks", { installed: true }), tool("syft", { in_scan: false })])
  assert.deepEqual(plan.install.map((i) => i.target), ["trivy"])
  assert.equal(plan.install[0].command, "winget install trivy")
  assert.equal(plan.manual.length, 0)
})

test("a pip tool with a target (the installed app) is a one-click install", () => {
  const plan = planSetup([tool("sqlmap", { hint: { method: "pip", command: "python -m venv x", target: "sqlmap" } })])
  assert.deepEqual(plan.install.map((i) => i.target), ["sqlmap"])
  assert.equal(plan.manual.length, 0)
})

test("tools without a target are manual", () => {
  const plan = planSetup([tool("semgrep", { hint: { method: "pip", command: "pip install semgrep" } }), tool("nmap", { hint: { method: "manual", url: "https://nmap.org" } })])
  assert.equal(plan.install.length, 0)
  assert.deepEqual(plan.manual.map((t) => t.name), ["semgrep", "nmap"])
})

test("two tools with the same target install once, and java gets a clear title", () => {
  const java = { method: "winget", command: "winget install java", target: "java" }
  const plan = planSetup([tool("zap", { hint: java }), tool("zap2", { hint: java })])
  assert.equal(plan.install.length, 1)
  assert.equal(plan.install[0].title, "Java (ZAP needs it)")
})

test("opt-in tools start unchecked and never trigger first-run setup", () => {
  const plan = planSetup([tool("trivy"), tool("nuclei", { opt_in: true })])
  assert.deepEqual(defaultPicks(plan), ["trivy"])
  assert.equal(needsSetup([tool("nuclei", { opt_in: true })]), false)
  assert.equal(needsSetup([tool("trivy")]), true)
  assert.equal(needsSetup([tool("trivy", { installed: true })]), false)
  assert.equal(needsSetup([tool("syft", { in_scan: false })]), false)
  // a missing tool that is only a download page cannot be fixed from the setup screen: no first-run screen for it
  assert.equal(needsSetup([tool("nuclei", { hint: { method: "manual", url: "https://example.com/releases" } })]), false)
  // a pip tool has a command to show: still triggers
  assert.equal(needsSetup([tool("semgrep", { hint: { method: "pip", command: "python -m pip install semgrep" } })]), true)
})
