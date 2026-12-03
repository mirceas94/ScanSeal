// Tiny Markdown subset for AI replies: **bold**, `code`, "1." and "-" lists. Output is data, never HTML.
export type Inline = { kind: "text" | "bold" | "code"; text: string }
export type Block = { kind: "p"; lines: Inline[][] } | { kind: "ol" | "ul"; items: Inline[][] }

export function inline(s: string): Inline[] {
  const out: Inline[] = []
  const re = /\*\*([^*]+)\*\*|`([^`]+)`/g
  let at = 0
  for (let m = re.exec(s); m; m = re.exec(s)) {
    if (m.index > at) out.push({ kind: "text", text: s.slice(at, m.index) })
    out.push(m[1] !== undefined ? { kind: "bold", text: m[1] } : { kind: "code", text: m[2] })
    at = m.index + m[0].length
  }
  if (at < s.length) out.push({ kind: "text", text: s.slice(at) })
  return out
}

export function blocks(text: string): Block[] {
  const out: Block[] = []
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line) {
      out.push({ kind: "p", lines: [] })
      continue
    }
    const item = /^(\d+[.)]|[-*•])\s+(.*)$/.exec(line)
    const kind = item ? (/^\d/.test(item[1]) ? "ol" : "ul") : "p"
    const last = out[out.length - 1]
    if (item && last?.kind === kind) (last as { items: Inline[][] }).items.push(inline(item[2]))
    else if (item) out.push({ kind: kind as "ol" | "ul", items: [inline(item[2])] })
    else if (last?.kind === "p") last.lines.push(inline(line))
    else out.push({ kind: "p", lines: [inline(line)] })
  }
  return out.filter((b) => (b.kind === "p" ? b.lines.length : b.items.length))
}
