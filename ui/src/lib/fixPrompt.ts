import { placeOf, toolsOf, type FindingFull } from "./results.ts"

const EVIDENCE_CAP = 4000 // a prompt is pasted into a chat: keep it short

/** A fixed template for a coding AI, filled from one finding. Nothing is sent anywhere; the user copies it.
 *  Evidence only when asked: it is raw tool output and can hold secrets found on the target. */
export function fixPrompt(f: FindingFull, withEvidence: boolean): string {
  const ids = [...(f.cwe_ids ?? []), ...(f.cve_ids ?? [])].filter(Boolean).join(", ")
  const lines: [string, string | null | undefined][] = [
    ["Title", f.title],
    ["Severity", f.severity],
    ["Location", placeOf(f)],
    ["Found by", toolsOf(f).join(", ")],
    ["Rule", f.rule_id],
    ["CWE / CVE", ids],
    ["What it means", f.description && f.description !== f.title ? f.description : null],
    ["Suggested fix from the tool", f.remediation],
  ]
  const body = lines.filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`)
  if (withEvidence && f.evidence) body.push(`Evidence (cut at ${EVIDENCE_CAP} characters):\n${f.evidence.slice(0, EVIDENCE_CAP)}`)
  return [
    "A security scanner reported this finding in my project. Find the cause in my code, fix it with the smallest safe change, and explain what you changed. Say if it looks like a false positive and why.",
    "",
    ...body,
  ].join("\n")
}
