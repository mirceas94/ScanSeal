// Results model (ui/src/lib/results.ts). No earlier test file covers it. Run: npm --prefix ui test
import assert from "node:assert/strict"
import { test } from "node:test"
import {
  applyFilters, brokenTools, countBySeverity, cveUrl, cweUrl, epssText, facet, fileNameFrom, filtersActive, groupFindings, NO_FILTERS, placeOf, safeUrl, sortFindings,
  certificateOf, verdictOf, type FindingFull, type ToolStatus,
} from "../src/lib/results.ts"

test("certificate: Critical/High or a failed tool is NOT READY; a missing tool never makes READY", () => {
  const T = (tool: string, status: ToolStatus["status"]): ToolStatus => ({ tool, status, findings: 0, detail: "" })
  const none = countBySeverity([])
  const high = countBySeverity([F("H", "High"), F("C", "Critical")])
  assert.equal(certificateOf("complete", high, [T("a", "ok")]).stamp, "NOT READY")
  assert.equal(certificateOf("complete", high, [T("a", "ok")]).line, "2 defects block release")
  assert.equal(certificateOf("complete", none, [T("a", "failed")]).line, "1 tool failed")
  assert.equal(certificateOf("complete", countBySeverity([F("M", "Medium")]), [T("a", "ok")]).stamp, "READY")
  const missing = certificateOf("complete", none, [T("a", "ok"), T("b", "missing"), T("c", "skipped")])
  assert.equal(missing.stamp, "INCOMPLETE")
  assert.deepEqual(missing.notTested.map((t) => t.tool), ["b", "c"])
  assert.equal(certificateOf("cancelled", none, [T("a", "ok")]).stamp, "INCOMPLETE")
  assert.equal(certificateOf("running", none).stamp, "IN PROGRESS")
  assert.equal(certificateOf("failed", none).stamp, "NO RESULT")
})

const F = (id: string, severity: FindingFull["severity"], o: Partial<FindingFull> = {}): FindingFull => ({
  id, severity, title: `title ${id}`, description: null, remediation: null, evidence: null, location: null, file_path: null,
  line_number: null, endpoint: null, method: null, scanner_name: "sast", rule_id: null, owasp_category: null,
  tool_source: ["bandit"], references: null, cve_ids: null, cwe_ids: null, cvss_score: null, ...o,
})
const LIST = [
  F("SA-1", "Low", { owasp_category: "A03:2021 - Injection" }),
  F("SA-2", "Critical", { tool_source: ["zap", "nuclei"], cvss_score: 9.1, cwe_ids: ["CWE-79"], title: "Reflected XSS" }),
  F("SA-3", "Critical", { tool_source: ["zap"], cvss_score: 9.8, title: "SQL injection", owasp_category: "A03:2021 - Injection" }),
  F("SA-4", "Info", { tool_source: null, scanner_name: "network" }),
  F("SA-5", "High", { endpoint: "/login", method: "POST" }),
]

test("sort: severity, then CVSS high first, then title", () => {
  assert.deepEqual(sortFindings(LIST).map((f) => f.id), ["SA-2", "SA-3", "SA-5", "SA-1", "SA-4"]) // SA-2 first: two tools found it
})

test("exploitation data: known exploited first, then higher EPSS, inside a severity; missing data never beats a score", () => {
  const L = [F("A", "High", { epss: 0.02 }), F("B", "High"), F("C", "High", { epss: 0.9 }), F("D", "High", { known_exploited: true, epss: 0.01 }), F("E", "Critical")]
  assert.deepEqual(sortFindings(L).map((f) => f.id), ["E", "D", "C", "A", "B"])
  assert.deepEqual(applyFilters(L, { ...NO_FILTERS, exploited: true }).map((f) => f.id), ["D"])
  assert.equal(filtersActive({ ...NO_FILTERS, exploited: true }), true)
  assert.equal(filtersActive(NO_FILTERS), false)
  assert.deepEqual([0.97, 0.004, 0, 1].map(epssText), ["97%", "<1%", "0%", "100%"])
})

test("counts by severity", () => {
  assert.deepEqual(countBySeverity(LIST), { Critical: 2, High: 1, Medium: 0, Low: 1, Info: 1 })
})

test("filters combine; the tool filter matches any source tool; scanner name is the fallback", () => {
  assert.deepEqual(applyFilters(LIST, { ...NO_FILTERS, tool: "nuclei" }).map((f) => f.id), ["SA-2"])
  assert.deepEqual(applyFilters(LIST, { ...NO_FILTERS, tool: "network" }).map((f) => f.id), ["SA-4"])
  assert.deepEqual(applyFilters(LIST, { ...NO_FILTERS, severities: ["Critical"], tool: "zap" }).map((f) => f.id), ["SA-2", "SA-3"])
  assert.deepEqual(applyFilters(LIST, { ...NO_FILTERS, owasp: "Not mapped", severities: ["Critical", "High"] }).map((f) => f.id), ["SA-2", "SA-5"])
  assert.equal(applyFilters(LIST, NO_FILTERS).length, 5)
})

test("search looks at id, title, CWE and location, ignoring case", () => {
  const ids = (query: string) => applyFilters(LIST, { ...NO_FILTERS, query }).map((f) => f.id)
  assert.deepEqual(ids("sql INJ"), ["SA-3"])
  assert.deepEqual(ids("cwe-79"), ["SA-2"])
  assert.deepEqual(ids("sa-5"), ["SA-5"])
  assert.deepEqual(ids("/login"), ["SA-5"])
  assert.deepEqual(ids("   "), LIST.map((f) => f.id))
})

test("grouping by tool puts a finding under every tool that reported it", () => {
  const g = groupFindings(LIST, "tool")
  const byKey = Object.fromEntries(g.map((x) => [x.key, x.items.map((f) => f.id)]))
  assert.deepEqual(byKey.zap, ["SA-2", "SA-3"])
  assert.deepEqual(byKey.nuclei, ["SA-2"])
  assert.deepEqual(byKey.network, ["SA-4"])
  assert.deepEqual(byKey.zap, sortFindings(applyFilters(LIST, { ...NO_FILTERS, tool: "zap" })).map((f) => f.id)) // same rows as the filter
  assert.deepEqual(g.map((x) => x.key), ["bandit", "zap", "network", "nuclei"]) // biggest first, ties by name
})

test("fix-first splits Critical and High from the rest; OWASP groups keep 'Not mapped'; severity groups are ordered", () => {
  const fix = groupFindings(LIST, "fix")
  assert.deepEqual(fix.map((x) => [x.title, x.items.length]), [["Fix first", 3], ["Then these", 2]])
  assert.deepEqual(groupFindings(LIST.slice(3, 4), "fix").map((x) => x.title), ["Then these"]) // no empty group
  assert.ok(groupFindings(LIST, "owasp").some((x) => x.key === "Not mapped" && x.items.length === 3))
  assert.deepEqual(groupFindings(LIST, "severity").map((x) => x.key), ["Critical", "High", "Low", "Info"])
})

test("facets count findings per tool and per OWASP category", () => {
  assert.deepEqual(facet(LIST, "tool").slice(0, 2), [{ value: "bandit", count: 2 }, { value: "zap", count: 2 }])
  assert.deepEqual(facet(LIST, "owasp")[0], { value: "Not mapped", count: 3 })
})

test("verdict: failed keeps nothing, cancelled is partial, no findings is never safe", () => {
  const none = countBySeverity([])
  assert.match(verdictOf("failed", none).text, /kept no findings/)
  assert.equal(verdictOf("failed", none).level, "info")
  const empty = verdictOf("complete", none)
  assert.deepEqual([empty.level, empty.word], ["info", "No findings"])
  assert.match(empty.text, /not a guarantee/)
  const worst = verdictOf("complete", countBySeverity(LIST))
  assert.deepEqual([worst.level, worst.word, worst.text], ["danger", "Danger", "5 findings, worst Critical."])
  assert.match(verdictOf("cancelled", countBySeverity(LIST)).text, /partial/)
  assert.equal(verdictOf("running", none).word, "Still running")
  assert.ok(verdictOf("complete", countBySeverity(LIST.slice(0, 1))).text.startsWith("1 finding,"))
})

test("verdict names tools that did not run; skipped is not a problem", () => {
  const T = (tool: string, status: ToolStatus["status"]): ToolStatus => ({ tool, status, findings: 0, detail: "" })
  const none = countBySeverity([])
  const tools = [T("semgrep", "missing"), T("trivy", "timeout"), T("gitleaks", "skipped"), T("headers", "ok"), T("zap", "failed")]
  assert.deepEqual(brokenTools(tools).map((t) => t.tool), ["semgrep", "trivy", "zap"])
  const incomplete = verdictOf("complete", none, tools)
  assert.deepEqual([incomplete.level, incomplete.word], ["caution", "Incomplete"])
  assert.match(incomplete.text, /3 tools did not run: semgrep, trivy, zap\./)
  const found = verdictOf("complete", countBySeverity(LIST), [T("semgrep", "missing")])
  assert.equal(found.text, "5 findings, worst Critical. 1 tool did not run: semgrep.")
  const clean = verdictOf("complete", none, [T("headers", "ok"), T("gitleaks", "skipped")])
  assert.deepEqual([clean.level, clean.word], ["info", "No findings"])
  assert.match(clean.text, /Every tool that ran reported nothing\. That is not a guarantee/)
  assert.match(verdictOf("cancelled", none, [T("nmap", "failed")]).text, /did not run: nmap\. The scan was cancelled/)
})

test("links: only http(s) references, only well-formed CWE and CVE ids", () => {
  assert.equal(safeUrl("https://example.com/a?b=1"), "https://example.com/a?b=1")
  assert.equal(safeUrl("http://127.0.0.1:8080/x"), "http://127.0.0.1:8080/x")
  for (const bad of ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "//evil.test", "not a url", ""]) assert.equal(safeUrl(bad), null, bad)
  assert.equal(cweUrl("CWE-79"), "https://cwe.mitre.org/data/definitions/79.html")
  for (const bad of ["CWE-", "CWE-79/../x", "cwe-79", "CWE-79 <script>", "79"]) assert.equal(cweUrl(bad), null, bad)
  assert.equal(cveUrl("CVE-2021-44228"), "https://nvd.nist.gov/vuln/detail/CVE-2021-44228")
  for (const bad of ["CVE-21-1", "CVE-2021-12", "CVE-2021-44228#x", "https://x"]) assert.equal(cveUrl(bad), null, bad)
})

test("place and download file name", () => {
  assert.equal(placeOf(F("a", "Low", { file_path: "src/a.py", line_number: 12 })), "src/a.py:12")
  assert.equal(placeOf(F("a", "Low", { file_path: "src/a.py" })), "src/a.py")
  assert.equal(placeOf(F("a", "Low", { endpoint: "/x", method: "GET" })), "GET /x")
  assert.equal(placeOf(F("a", "Low", { location: "somewhere" })), "somewhere")
  assert.equal(fileNameFrom('attachment; filename="security-report-7.sarif"', "x"), "security-report-7.sarif")
  assert.equal(fileNameFrom('attachment; filename="../../evil"', "fallback.json"), "fallback.json")
  assert.equal(fileNameFrom(null, "fallback.json"), "fallback.json")
})

test("suppressed findings: hidden by default, not counted, shown on request, named in the verdict", () => {
  const S = { status: "accepted" as const, reason: "known", created: 1, expires: null }
  const mixed = [F("SA-1", "Critical", { suppressed: S }), F("SA-2", "Low")]
  assert.deepEqual(countBySeverity(mixed), { Critical: 0, High: 0, Medium: 0, Low: 1, Info: 0 })
  assert.deepEqual(applyFilters(mixed, NO_FILTERS).map((f) => f.id), ["SA-2"])
  assert.deepEqual(applyFilters(mixed, { ...NO_FILTERS, showSuppressed: true }).map((f) => f.id), ["SA-1", "SA-2"])
  assert.equal(filtersActive({ ...NO_FILTERS, showSuppressed: true }), true)
  assert.match(verdictOf("complete", countBySeverity(mixed), [], 1).text, /^1 finding, worst Low\. 1 suppressed finding is not counted\.$/)
  // only suppressed findings must never read as a clean scan
  const only = verdictOf("complete", countBySeverity([mixed[0]]), [{ tool: "zap", status: "ok", findings: 1, detail: "" }], 1)
  assert.equal(only.word, "No open findings")
  assert.match(only.text, /suppressed, so none is open\. Suppressed is not fixed\./)
  assert.doesNotMatch(only.text, /reported nothing/)
  assert.equal(verdictOf("complete", countBySeverity([]), [], 0).word, "No findings", "no suppressions: wording unchanged")
})
