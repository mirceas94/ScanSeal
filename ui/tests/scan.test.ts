// Pure form logic of the New scan screen. Run: npm --prefix ui test   (Node's built-in runner, no extra packages)
import assert from "node:assert/strict"
import { test } from "node:test"
import {
  activeToolsOn, applyProject, applyRepoConfig, buildRequest, consentFor, defaultOn, emptyForm, hasUserinfo, hostOf, isLoopback, projectPayload, repoError, targetError, timeEstimate, toolOn, withProfile, withTool,
  type ProfileInfo, type Project, type ToolInfo,
} from "../src/lib/scan.ts"

const ALL = (q: boolean, s = true, d = true) => ({ quick: q, standard: s, deep: d })
const tool = (name: string, o: Partial<ToolInfo> = {}): ToolInfo => ({
  name, title: name, purpose: "", phase: "dast", tier: "A", active: false, installed: true, version: "", hint: {},
  in_scan: true, switchable: true, opt_in: false, defaults: ALL(true), ...o,
})
const NUCLEI = tool("nuclei", { active: true, defaults: ALL(false) })           // active tools: off in Quick
const SQLMAP = tool("sqlmap", { active: true, opt_in: true, defaults: ALL(false, false, false) })
const TRIVY = tool("trivy", { phase: "dependency", switchable: false })
const BANDIT = tool("bandit", { phase: "sast" })
const ZAP = tool("zap", { active: true })                                        // ZAP runs in every profile
const TOOLS = [NUCLEI, SQLMAP, TRIVY, BANDIT, ZAP]
const PROFILES: ProfileInfo[] = [
  { id: "quick", label: "Quick - passive (~1-3 min)", active: false },
  { id: "standard", label: "Standard - adds active scan (~5-20 min)", active: true },
]

test("defaults follow the profile; opt-in is always off; built-in is always on", () => {
  assert.equal(defaultOn(NUCLEI, "quick"), false)
  assert.equal(defaultOn(NUCLEI, "standard"), true)
  assert.equal(defaultOn(BANDIT, "quick"), true)
  assert.equal(defaultOn(SQLMAP, "deep"), false)
  assert.equal(defaultOn(TRIVY, "quick"), true)
  assert.equal(defaultOn(ZAP, "quick"), true)
})

test("overrides are stored only when they differ from the default", () => {
  let f = { ...emptyForm(), profile: "standard" }
  f = withTool(f, NUCLEI, false)
  assert.deepEqual(f.tools, { nuclei: false })
  f = withTool(f, NUCLEI, true)
  assert.deepEqual(f.tools, {})
  f = withTool(f, SQLMAP, true)
  assert.equal(toolOn(SQLMAP, f), true)
  assert.equal(toolOn(TRIVY, { ...f, tools: { trivy: false } }), true) // locked tools ignore overrides
})

test("uninstalled tools are never enabled, cannot be toggled, and are excluded from active tools", () => {
  const missingNuclei = tool("nuclei", { active: true, installed: false, defaults: ALL(true) })
  const missingSqlmap = tool("sqlmap", { active: true, opt_in: true, installed: false, defaults: ALL(false, false, false) })
  const f = { ...emptyForm(), target_url: "https://example.com", profile: "standard" }
  assert.equal(toolOn(missingNuclei, f), false)
  assert.deepEqual(withTool(f, missingNuclei, true).tools, {})
  assert.deepEqual(activeToolsOn(f, [missingNuclei, ZAP]).map((t) => t.name), ["zap"])
  assert.equal(consentFor({ ...f, profile: "quick", tools: { sqlmap: true } }, PROFILES, [missingSqlmap]).needed, false)
})

test("switching profile drops overrides that became the default", () => {
  let f = { ...emptyForm(), profile: "standard" }
  f = withTool(f, NUCLEI, false) // off in standard = override
  const q = withProfile(f, "quick", TOOLS) // off is the default in quick
  assert.deepEqual(q.tools, {})
})

test("consent: remote active scan needs authorization, loopback does not, source-only needs nothing", () => {
  const remote = { ...emptyForm(), target_url: "https://example.com", profile: "standard" }
  const c = consentFor(remote, PROFILES, TOOLS)
  assert.deepEqual([c.needed, c.active, c.needsAuthorization, c.host], [true, true, true, "example.com"])
  const local = consentFor({ ...remote, target_url: "http://127.0.0.1:8766" }, PROFILES, TOOLS)
  assert.deepEqual([local.needed, local.active, local.needsAuthorization], [true, true, false]) // confirm, but no ownership tick
  assert.equal(consentFor({ ...remote, profile: "quick" }, PROFILES, TOOLS).needed, false)
  assert.equal(consentFor({ ...emptyForm(), source_path: "/work/x", profile: "standard" }, PROFILES, TOOLS).needed, false)
  const sql = consentFor({ ...remote, target_url: "http://localhost:1", tools: { sqlmap: true } }, PROFILES, TOOLS)
  assert.deepEqual([sql.needed, sql.sqlmap, sql.needsAuthorization], [true, true, false]) // SQLMap always confirms
  const q = consentFor({ ...remote, profile: "quick", tools: { nuclei: true } }, PROFILES, TOOLS)
  assert.deepEqual([q.active, q.needsAuthorization], [true, true]) // an active tool switched on makes Quick active
})

test("hosts and loopback", () => {
  assert.equal(hostOf("http://[::1]:8000/x"), "::1")
  assert.equal(hostOf("not a url"), "")
  for (const h of ["localhost", "a.localhost", "127.0.0.1", "127.1.2.3", "::1"]) assert.equal(isLoopback(h), true, h)
  for (const h of ["example.com", "127.0.0.1.evil.com", "10.0.0.1", ""]) assert.equal(isLoopback(h), false, h)
})

test("request body leaves out empty fields and other modes' credentials", () => {
  const f = { ...emptyForm(), target_url: " http://127.0.0.1:1 ", profile: "quick" }
  assert.deepEqual(buildRequest(f, false), { profile: "quick", target_url: "http://127.0.0.1:1" })
  const hdr = { ...f, auth: { ...f.auth, mode: "header" as const, header: "X-Key: abc", password: "leftover", login_url: "http://x/login" } }
  const b1 = buildRequest(hdr, true) as { auth: Record<string, string>; authorized: boolean }
  assert.deepEqual(b1.auth, { header: "X-Key: abc" })
  assert.equal(b1.authorized, true)
  const form = { ...f, auth: { ...f.auth, mode: "form" as const, header: "stale", login_url: "http://127.0.0.1:1/login", username: "u", password: "p", logged_in_regex: "Sign out" } }
  const b2 = buildRequest(form, false) as { auth: Record<string, string> }
  assert.equal("header" in b2.auth, false)
  assert.deepEqual(b2.auth, { login_url: "http://127.0.0.1:1/login", username: "u", password: "p", username_field: "username", password_field: "password", logged_in_regex: "Sign out" })
  const folderOnly = { ...emptyForm(), source_path: "/work/src", api_spec: "x.json", auth: { ...emptyForm().auth, mode: "header" as const, header: "A: b" } }
  assert.deepEqual(buildRequest(folderOnly, false), { profile: "standard", source_path: "/work/src" }) // web-only options dropped
})

test("small helpers", () => {
  assert.equal(targetError("ftp://x"), "Use a full address that starts with http:// or https://")
  assert.equal(targetError("http://x"), "")
  assert.equal(targetError(""), "")
  assert.match(targetError("http://user:pass@127.0.0.1:1"), /Remove the user name/)
  assert.equal(hasUserinfo("http://user@host"), true)
  assert.equal(hasUserinfo("http://host/a@b"), false)
  assert.equal(timeEstimate("Quick - x (~1-3 min)"), "about 1-3 min")
  assert.equal(timeEstimate("Deep - x, up to 1 hour"), "up to 1 hour")
  assert.equal(timeEstimate("Custom"), "")
})

test("login regexes keep their spaces; other fields are trimmed", () => {
  const f = { ...emptyForm(), target_url: "http://127.0.0.1:1", auth: { ...emptyForm().auth, mode: "form" as const, login_url: " http://127.0.0.1:1/login ",
    username: "u", password: "p", logged_in_regex: " Logout ", logged_out_regex: "  " } }
  const a = (buildRequest(f, false) as { auth: Record<string, string> }).auth
  assert.equal(a.logged_in_regex, " Logout ")
  assert.equal(a.login_url, "http://127.0.0.1:1/login")
  assert.equal("logged_out_regex" in a, false)
})

test("license notes are sent only when switched on and there is a folder or repository", () => {
  const folder = { ...emptyForm(), source_path: "/work/src" }
  assert.deepEqual(buildRequest(folder, false), { profile: "standard", source_path: "/work/src" }) // off by default
  assert.deepEqual(buildRequest({ ...folder, licenses: true }, false), { profile: "standard", source_path: "/work/src", licenses: true })
  assert.deepEqual(buildRequest({ ...emptyForm(), target_url: "http://127.0.0.1:1", licenses: true }, false), { profile: "standard", target_url: "http://127.0.0.1:1" }) // web only: no packages
})

test("a repository address is sent alone, with shallow only when asked, and never together with a folder", () => {
  const repo = { ...emptyForm(), repo_url: " https://github.com/octocat/Hello-World " }
  assert.deepEqual(buildRequest(repo, false), { profile: "standard", repo_url: "https://github.com/octocat/Hello-World" })
  assert.deepEqual(buildRequest({ ...repo, shallow: true }, false), { profile: "standard", repo_url: "https://github.com/octocat/Hello-World", shallow: true })
  assert.deepEqual(buildRequest({ ...emptyForm(), shallow: true }, false), { profile: "standard" }) // no address: the flag means nothing
  for (const ok of ["https://github.com/a/b", "https://github.com/a/b.git", "https://GitHub.com/a-b/c.d/", ""]) assert.equal(repoError({ ...emptyForm(), repo_url: ok }), "", ok)
  for (const bad of ["github.com/a/b", "http://github.com/a/b", "https://github.com/a", "https://evil.com/a/b", "https://github.com/a/b/tree/main", "git@github.com:a/b"])
    assert.notEqual(repoError({ ...emptyForm(), repo_url: bad }), "", bad)
  assert.match(repoError({ ...emptyForm(), repo_url: "https://github.com/a/b", source_path: "C:\\x" }), /not both/)
})

test("applyRepoConfig applies profile, tool overrides, licenses, and scope into request", () => {
  const base = { ...emptyForm(), source_path: "/work/src", profile: "quick" }
  const applied = applyRepoConfig(
    base,
    { profile: "standard", licenses: true, scope: ["staging.example.com"], tools: { nuclei: false, bandit: true } },
    TOOLS,
  )
  assert.equal(applied.profile, "standard")
  assert.equal(applied.licenses, true)
  assert.deepEqual(applied.scope, ["staging.example.com"])
  // bandit=true matches standard default so it is normalized out; nuclei=false stays an explicit override
  assert.deepEqual(applied.tools, { nuclei: false })
  const req = buildRequest(applied, false)
  assert.deepEqual(req, {
    profile: "standard",
    source_path: "/work/src",
    licenses: true,
    tools: { nuclei: false },
    scope: ["staging.example.com"],
  })
})

test("project_id and exclude_paths are sent only when set", () => {
  const f = { ...emptyForm(), source_path: "/work/src" }
  assert.deepEqual(buildRequest(f, false), { profile: "standard", source_path: "/work/src" })
  const withProject = { ...f, project_id: 7, exclude_paths: [" vendor/** ", "", "tests/fixtures/**"] }
  assert.deepEqual(buildRequest(withProject, false), {
    profile: "standard",
    source_path: "/work/src",
    project_id: 7,
    exclude_paths: ["vendor/**", "tests/fixtures/**"],
  })
  assert.equal("project_id" in buildRequest({ ...f, project_id: null }, false), false)
  assert.equal("exclude_paths" in buildRequest({ ...f, exclude_paths: [] }, false), false)
})

test("applyRepoConfig applies exclude_paths when present and leaves them untouched when absent", () => {
  const base = { ...emptyForm(), source_path: "/work/src", exclude_paths: ["old/**"] }
  const kept = applyRepoConfig(base, { licenses: true }, TOOLS)
  assert.deepEqual(kept.exclude_paths, ["old/**"])
  const applied = applyRepoConfig(base, { exclude_paths: ["tests/fixtures/**", "vendor/**"] }, TOOLS)
  assert.deepEqual(applied.exclude_paths, ["tests/fixtures/**", "vendor/**"])
  assert.deepEqual(buildRequest(applied, false).exclude_paths, ["tests/fixtures/**", "vendor/**"])
})

test("applyProject loads preset fields, preserves auth and exclude paths, and keeps source/repo exclusive", () => {
  const auth = { ...emptyForm().auth, mode: "header" as const, header: "Authorization: Bearer secret" }
  const base = { ...emptyForm(), auth, exclude_paths: ["vendor/**"], project_id: 2 }
  const project: Project = {
    id: 5,
    name: "Shop API",
    target_url: "https://shop.example",
    source_path: "C:\\src\\shop",
    repo_url: "https://github.com/org/shop",
    shallow: true,
    profile: "deep",
    api_spec: "openapi.yaml",
    graphql_url: "https://shop.example/graphql",
    scope: ["shop.example"],
    tools: { nuclei: true },
    licenses: true,
    created: 1,
    updated: 2,
    scan_count: 3,
    last_scan_at: 4,
  }
  const next = applyProject(base, project)
  assert.equal(next.project_id, 5)
  assert.equal(next.target_url, "https://shop.example")
  assert.equal(next.source_path, "C:\\src\\shop")
  assert.equal(next.repo_url, "")
  assert.equal(next.shallow, true)
  assert.equal(next.licenses, true)
  assert.equal(next.profile, "deep")
  assert.equal(next.api_spec, "openapi.yaml")
  assert.equal(next.graphql_url, "https://shop.example/graphql")
  assert.deepEqual(next.scope, ["shop.example"])
  assert.deepEqual(next.tools, { nuclei: true })
  assert.deepEqual(next.exclude_paths, ["vendor/**"])
  assert.deepEqual(next.auth, auth)

  const repoOnly = applyProject(base, { ...project, source_path: "", repo_url: "https://github.com/org/shop" })
  assert.equal(repoOnly.source_path, "")
  assert.equal(repoOnly.repo_url, "https://github.com/org/shop")
})

test("projectPayload allowlists form fields and never emits credentials", () => {
  const f = {
    ...emptyForm(),
    target_url: " https://shop.example ",
    source_path: " /src/shop ",
    shallow: true,
    licenses: true,
    profile: "deep",
    api_spec: " spec.yaml ",
    graphql_url: " https://shop.example/graphql ",
    scope: ["shop.example"],
    tools: { nuclei: true },
    auth: { ...emptyForm().auth, mode: "header" as const, header: "Authorization: Bearer secret" },
    project_id: 9,
    exclude_paths: ["vendor/**"],
  }
  const payload = projectPayload(f, "  Shop API  ")
  assert.deepEqual(payload, {
    name: "Shop API",
    target_url: "https://shop.example",
    source_path: "/src/shop",
    repo_url: "",
    shallow: true,
    profile: "deep",
    api_spec: "spec.yaml",
    graphql_url: "https://shop.example/graphql",
    scope: ["shop.example"],
    tools: { nuclei: true },
    licenses: true,
  })
  for (const forbidden of ["auth", "authorized", "project_id", "exclude_paths"]) {
    assert.equal(forbidden in payload, false, forbidden)
  }
  assert.equal(JSON.stringify(payload).includes("secret"), false)
})
