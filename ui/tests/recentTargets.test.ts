import assert from "node:assert/strict"
import { test } from "node:test"
import {
  dismissTarget,
  extractHistoryTargets,
  filterTargetSuggestions,
  loadHiddenTargets,
  loadRecentTargets,
  mergeTargetLists,
  rememberTarget,
} from "../src/lib/recentTargets.ts"

function memStorage() {
  const data = new Map<string, string>()
  return {
    getItem: (k: string) => (data.has(k) ? data.get(k)! : null),
    setItem: (k: string, v: string) => {
      data.set(k, v)
    },
  }
}

test("extractHistoryTargets splits web, folder, and GitHub repos while skipping imports and credentials", () => {
  const buckets = extractHistoryTargets([
    { target_url: "https://app.example.com/", source_path: "" },
    { target_url: "https://app.example.com", source_path: "C:\\Projects\\MyApp\\" },
    { target_url: "https://user:secret@private.example.com", source_path: "imported: scan.sarif" },
    { target_url: "", source_path: "https://github.com/octocat/hello-world" },
    { target_url: "", source_path: "c:\\projects\\myapp" },
    { target_url: "", source_path: "https://github.com/OctoCat/Hello-World/" },
  ])
  assert.deepEqual(buckets.web, ["https://app.example.com/"])
  assert.deepEqual(buckets.folder, ["C:\\Projects\\MyApp\\"])
  assert.deepEqual(buckets.repo, ["https://github.com/octocat/hello-world"])
})

test("filterTargetSuggestions filters live as user types, but shows all when empty or exact match", () => {
  const items = ["https://renthis.ro", "http://127.0.0.1:8000", "https://staging.example.com"]
  assert.deepEqual(filterTargetSuggestions(items, "", "web"), items)
  assert.deepEqual(filterTargetSuggestions(items, "https://renthis.ro", "web"), items)
  assert.deepEqual(filterTargetSuggestions(items, "127.0", "web"), ["http://127.0.0.1:8000"])
  assert.deepEqual(filterTargetSuggestions(items, "STAG", "web"), ["https://staging.example.com"])
  assert.deepEqual(filterTargetSuggestions(items, "nomatch", "web"), [])
})

test("rememberTarget and dismissTarget persist, deduplicate, and respect hidden items across merge", () => {
  const s = memStorage()
  rememberTarget("web", "https://a.example", s)
  rememberTarget("web", "https://b.example", s)
  rememberTarget("web", "https://user:pass@nope.example", s)
  assert.deepEqual(loadRecentTargets(s).web, ["https://b.example", "https://a.example"])

  dismissTarget("web", "https://a.example", s)
  assert.deepEqual(loadRecentTargets(s).web, ["https://b.example"])
  assert.deepEqual(loadHiddenTargets(s).web, ["https://a.example"])

  // Merging DB history must not resurrect dismissed item
  const merged = mergeTargetLists("web", loadRecentTargets(s).web, ["https://a.example/", "https://c.example"], loadHiddenTargets(s).web)
  assert.deepEqual(merged, ["https://b.example", "https://c.example"])

  // Explicitly scanning it again un-hides it
  rememberTarget("web", "https://a.example", s)
  assert.deepEqual(loadHiddenTargets(s).web, [])
  assert.deepEqual(loadRecentTargets(s).web, ["https://a.example", "https://b.example"])
})
