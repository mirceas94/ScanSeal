import assert from "node:assert/strict"
import { test } from "node:test"
import {
  buildDiagnostics,
  formatBytes,
  getDefaultLicenses,
  getDefaultProfile,
  getNotifyDone,
  getRailCollapsed,
  setDefaultLicenses,
  setDefaultProfile,
  setNotifyDone,
  setRailCollapsed,
} from "../src/lib/prefs.ts"

function memStorage() {
  const data = new Map<string, string>()
  return {
    getItem: (k: string) => (data.has(k) ? data.get(k)! : null),
    setItem: (k: string, v: string) => {
      data.set(k, v)
    },
  }
}

test("scan defaults and sidebar preference persist and fall back cleanly", () => {
  const s = memStorage()
  assert.equal(getDefaultProfile(s), "standard")
  assert.equal(getDefaultLicenses(s), false)
  assert.equal(getRailCollapsed(s), false)

  setDefaultProfile("deep", s)
  setDefaultLicenses(true, s)
  setRailCollapsed(true, s)

  assert.equal(getDefaultProfile(s), "deep")
  assert.equal(getDefaultLicenses(s), true)
  assert.equal(getRailCollapsed(s), true)

  s.setItem("sa.default.profile", "unknown-profile")
  assert.equal(getDefaultProfile(s), "standard")
})

test("scan-finished notification is on until turned off", () => {
  const s = memStorage()
  assert.equal(getNotifyDone(s), true)
  setNotifyDone(false, s)
  assert.equal(getNotifyDone(s), false)
  setNotifyDone(true, s)
  assert.equal(getNotifyDone(s), true)
})

test("formatBytes produces readable units", () => {
  assert.equal(formatBytes(0), "0 B")
  assert.equal(formatBytes(-5), "0 B")
  assert.equal(formatBytes(512), "512 B")
  assert.equal(formatBytes(1536), "1.50 KB")
  assert.equal(formatBytes(12 * 1024), "12.0 KB")
  assert.equal(formatBytes(2.5 * 1024 * 1024), "2.50 MB")
})

test("buildDiagnostics includes version and scanner count without secrets", () => {
  const out = buildDiagnostics({
    version: "0.3.0",
    packaged: true,
    os: "Windows 11",
    python: "3.11.9",
    installedTools: 14,
    totalTools: 18,
  })
  assert.match(out, /ScanSeal v0\.3\.0/)
  assert.match(out, /Packaged desktop/)
  assert.match(out, /Windows 11/)
  assert.match(out, /14 of 18 installed/)
})
