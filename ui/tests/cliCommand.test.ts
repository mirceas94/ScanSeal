// Pure CLI command and .scanseal.toml builders. Run: npm --prefix ui test
import assert from "node:assert/strict"
import { test } from "node:test"
import { buildCliCommand, buildCliCommandFromScan, buildTomlConfig } from "../src/lib/cliCommand.ts"
import { emptyForm, type ScanForm, type ToolInfo } from "../src/lib/scan.ts"

const ALL = (q: boolean, s = true, d = true) => ({ quick: q, standard: s, deep: d })
const tool = (name: string, o: Partial<ToolInfo> = {}): ToolInfo => ({
  name, title: name, purpose: "", phase: "dast", tier: "A", active: false, installed: true, version: "", hint: {},
  in_scan: true, switchable: true, opt_in: false, defaults: ALL(true), ...o,
})
const form = (o: Partial<ScanForm> = {}): ScanForm => ({ ...emptyForm(), profile: "standard", ...o })

test("buildCliCommand: web target, scope, sorted tool overrides, and header auth reference only the env var", () => {
  const tools = [
    tool("nuclei", { defaults: ALL(false, false, false) }),
    tool("bandit", { defaults: ALL(true) }),
    tool("trivy", { switchable: false, defaults: ALL(true) }),
    tool("zap", { defaults: ALL(true) }),
    tool("sqlmap", { defaults: ALL(false, false, false), opt_in: true }),
    tool("grype", { installed: false, defaults: ALL(true) }),
  ]
  const f = form({
    target_url: " https://staging.example.com ",
    scope: ["staging.example.com", "*.staging.example.com"],
    tools: { nuclei: true, bandit: false, trivy: false, zap: true },
    auth: { ...emptyForm().auth, mode: "header", header: "Authorization: Bearer TOP-SECRET-TOKEN", password: "leftover-password" },
  })
  const cmd = buildCliCommand(f, tools)

  assert.equal(
    cmd,
    'scanseal-cli.exe scan --target https://staging.example.com --profile standard --scope staging.example.com --scope "*.staging.example.com" --disable bandit --enable nuclei --auth-header-env SCANSEAL_AUTH_HEADER',
  )
  assert.ok(!cmd.includes("TOP-SECRET-TOKEN"))
  assert.ok(!cmd.includes("leftover-password"))
  assert.ok(!cmd.includes("--authorized"), "authorization is opt-in and never implied")
  assert.ok(!cmd.includes("--disable grype"), "uninstalled tools without an override do not become fake disables")
  assert.ok(!cmd.includes("sqlmap"))
  assert.ok(!cmd.includes("trivy"))

  assert.equal(
    buildCliCommand(f, tools, { authorized: true }),
    `${cmd} --authorized`,
  )
})

test("buildCliCommand: source folder, api spec, graphql, licenses, quoting, and repo + shallow", () => {
  const folder = form({
    source_path: "C:\\My Project\\app",
    profile: "deep",
    api_spec: "specs\\api spec.yaml",
    graphql_url: "https://app.example.com/graphql?tenant=1&v=2",
    licenses: true,
  })
  assert.equal(
    buildCliCommand(folder, []),
    'scanseal-cli.exe scan --source "C:\\My Project\\app" --profile deep --api-spec "specs\\api spec.yaml" --graphql-url "https://app.example.com/graphql?tenant=1&v=2" --licenses',
  )

  // PowerShell expansion chars are backtick-escaped inside double quotes.
  const dollar = form({ source_path: "C:\\work\\$app dir" })
  assert.ok(buildCliCommand(dollar, []).includes('--source "C:\\work\\`$app dir"'))

  const repo = form({ repo_url: "https://github.com/octocat/Hello-World", shallow: true })
  assert.equal(
    buildCliCommand(repo, []),
    "scanseal-cli.exe scan --repo https://github.com/octocat/Hello-World --shallow --profile standard",
  )
  assert.equal(
    buildCliCommand({ ...repo, shallow: false }, []),
    "scanseal-cli.exe scan --repo https://github.com/octocat/Hello-World --profile standard",
  )
})

test("buildCliCommand: never copies raw secrets or URL userinfo", () => {
  const embedded = form({
    target_url: "https://alice:s3cr3t@example.com/app",
    auth: { ...emptyForm().auth, mode: "form", password: "hunter2", login_url: "https://example.com/login", username: "alice" },
  })
  const cmd = buildCliCommand(embedded, [])
  assert.equal(cmd, "scanseal-cli.exe scan --target https://example.com/app --profile standard")
  assert.ok(!cmd.includes("s3cr3t"))
  assert.ok(!cmd.includes("alice"))
  assert.ok(!cmd.includes("hunter2"))

  // A non-empty header is enough to request the env-var indirection, even when a stale mode is set.
  const staleHeader = form({
    target_url: "https://example.com",
    auth: { ...emptyForm().auth, mode: "form", header: "X-Api-Key: raw-secret-value", password: "hunter2" },
  })
  const cmd2 = buildCliCommand(staleHeader, [])
  assert.ok(cmd2.includes("--auth-header-env SCANSEAL_AUTH_HEADER"))
  assert.ok(!cmd2.includes("raw-secret-value"))
  assert.ok(!cmd2.includes("hunter2"))
})

test("buildCliCommandFromScan: web, folder, GitHub repo, imported SARIF, and stripped credentials", () => {
  assert.equal(
    buildCliCommandFromScan({ target_url: "https://example.com", source_path: "", profile: "standard" }),
    "scanseal-cli.exe scan --target https://example.com --profile standard",
  )
  assert.equal(
    buildCliCommandFromScan({ target_url: "", source_path: "C:\\Src\\My App", profile: "deep" }),
    'scanseal-cli.exe scan --source "C:\\Src\\My App" --profile deep',
  )
  assert.equal(
    buildCliCommandFromScan({
      target_url: "https://example.com",
      source_path: "https://github.com/octocat/Hello-World",
      profile: "standard",
    }),
    "scanseal-cli.exe scan --target https://example.com --repo https://github.com/octocat/Hello-World --profile standard",
  )
  assert.equal(
    buildCliCommandFromScan({ target_url: "", source_path: "imported: codeql.sarif", profile: "imported" }),
    "scanseal-cli.exe scan",
  )
  const clean = buildCliCommandFromScan({
    target_url: "https://bob:topsecret@example.com/",
    source_path: "",
    profile: "quick",
  })
  assert.equal(clean, "scanseal-cli.exe scan --target https://example.com/ --profile quick")
  assert.ok(!clean.includes("topsecret") && !clean.includes("bob"))
})

test("buildTomlConfig: allowlisted document, optional arrays, escaped strings, sorted quoted tool keys", () => {
  const tools = [
    tool("osv-scanner", { defaults: ALL(true) }),
    tool("nuclei", { defaults: ALL(false, false, false) }),
    tool("bandit", { defaults: ALL(true) }),
    tool("zap", { defaults: ALL(true) }),
    tool("trivy", { switchable: false, defaults: ALL(true) }),
    tool("grype", { installed: false, defaults: ALL(true) }),
  ]
  const f = form({
    target_url: "https://staging.example.com",
    source_path: "C:\\work\\app",
    repo_url: "https://github.com/octocat/Hello-World",
    api_spec: "spec.yaml",
    graphql_url: "https://staging.example.com/graphql",
    licenses: true,
    scope: [" staging.example.com ", "*.internal.example", ""],
    tools: { "osv-scanner": false, nuclei: true, bandit: false, zap: true, trivy: false },
  })
  const toml = buildTomlConfig(f, tools, {
    failOn: "medium",
    excludePaths: ["tests\\fixtures\\**", 'vendor/"old bin"'],
  })

  assert.equal(
    toml,
    [
      "version = 1",
      'profile = "standard"',
      'fail_on = "medium"',
      "licenses = true",
      'scope = ["staging.example.com", "*.internal.example"]',
      'exclude_paths = ["tests\\\\fixtures\\\\**", "vendor/\\"old bin\\""]',
      "",
      "[tools]",
      "bandit = false",
      "nuclei = true",
      '"osv-scanner" = false',
      "",
    ].join("\n"),
  )

  for (const key of ["authorized", "auth", "target_url", "repo_url", "api_spec", "graphql_url"]) {
    assert.doesNotMatch(toml, new RegExp(`^\\s*${key}\\s*=`, "m"))
    assert.equal(toml.includes(key), false, `${key} must not appear anywhere in the generated config`)
  }
  assert.ok(!toml.includes("https://"))
  assert.ok(!toml.includes("C:"))
})

test("buildTomlConfig: defaults, fallback fail_on, and omitted optional sections", () => {
  const toml = buildTomlConfig(
    form({ profile: "quick", licenses: false, scope: [], tools: { zap: true } }),
    [tool("zap", { defaults: ALL(true) }), tool("bandit", { defaults: ALL(true) })],
    { failOn: "not-a-level", excludePaths: ["  "] },
  )
  assert.equal(
    toml,
    ['version = 1', 'profile = "quick"', 'fail_on = "high"', "licenses = false", ""].join("\n"),
  )
})
