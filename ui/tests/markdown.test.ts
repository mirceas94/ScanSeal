import assert from "node:assert/strict"
import { test } from "node:test"
import { blocks, inline } from "../src/lib/markdown.ts"

test("bold and code become tokens, markers are dropped", () => {
  assert.deepEqual(inline("is `p=none` and **bad** ok"), [
    { kind: "text", text: "is " },
    { kind: "code", text: "p=none" },
    { kind: "text", text: " and " },
    { kind: "bold", text: "bad" },
    { kind: "text", text: " ok" },
  ])
})

test("numbered and bulleted lines group into lists, blank line splits paragraphs", () => {
  const b = blocks("**Fix**\n1. one\n2. two\n\nNo - fine\n- a\n- b")
  assert.deepEqual(b.map((x) => x.kind), ["p", "ol", "p", "ul"])
  assert.equal((b[1] as { items: unknown[] }).items.length, 2)
})

test("html in the reply stays plain text", () => {
  const t = inline("<img src=x onerror=alert(1)>")
  assert.deepEqual(t, [{ kind: "text", text: "<img src=x onerror=alert(1)>" }])
})
