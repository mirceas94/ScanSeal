import assert from "node:assert/strict"
import { test } from "node:test"
import { ageLabel, staleWarning, type DbRow } from "../src/lib/databases.ts"

const row = (o: Partial<DbRow>): DbRow => ({ tool: "trivy", title: "Trivy", updated: 1, age_days: 0.4, warn_days: 7, stale: false, ...o })

test("age wording", () => {
  assert.equal(ageLabel(row({ age_days: 0.4 })), "Built today")
  assert.equal(ageLabel(row({ age_days: 1.7 })), "Built 1 day ago")
  assert.equal(ageLabel(row({ age_days: 9.2 })), "Built 9 days ago")
  assert.equal(ageLabel(row({ age_days: null })), "Build date unknown")
})

test("a warning names only stale databases, unknown age gives none", () => {
  assert.equal(staleWarning([row({}), row({ tool: "grype", title: "Grype", stale: null, age_days: null })]), "")
  const w = staleWarning([row({ stale: true, age_days: 9.2 }), row({ tool: "grype", title: "Grype", stale: false })])
  assert.match(w, /Trivy \(9 days old\)/)
  assert.doesNotMatch(w, /Grype/)
})
