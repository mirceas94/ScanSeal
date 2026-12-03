import { Check, Copy, Eye, EyeOff, ShieldOff, Sparkles, X } from "lucide-react"
import { useEffect, useRef, useState, type ReactNode } from "react"
import { Dotted, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog"
import { api } from "@/lib/api"
import { fixPrompt } from "@/lib/fixPrompt"
import { blocks, type Inline } from "@/lib/markdown"
import { cveUrl, cweUrl, epssText, placeOf, safeUrl, SUPPRESS_WORD, toolsOf, type FindingFull, type Suppression } from "@/lib/results"
import { SEV_SOFT } from "@/lib/severity"
import { cn } from "@/lib/utils"

const EVIDENCE_CAP = 20000 // a scanner can attach a whole response body
const REASON_MAX = 500 // the API refuses more
const FIELD =
  "w-full min-w-0 rounded-md border border-line-strong bg-well px-3 text-body text-paper placeholder:text-mute/80 transition-colors hover:border-field focus:border-primary"

const when = (unix: number) => new Date(unix * 1000).toLocaleDateString()

const Spans = ({ parts }: { parts: Inline[] }) => (
  <>
    {parts.map((t, i) =>
      t.kind === "bold" ? <strong key={i} className="font-semibold text-paper">{t.text}</strong>
      : t.kind === "code" ? <code key={i} className="font-mono text-primary-ink">{t.text}</code>
      : t.text,
    )}
  </>
)

function Reply({ text }: { text: string }) {
  return (
    <div className="grid gap-2 text-body [overflow-wrap:anywhere]">
      {blocks(text).map((b, i) =>
        b.kind === "p" ? (
          <p key={i}>{b.lines.map((l, j) => <span key={j} className="block"><Spans parts={l} /></span>)}</p>
        ) : b.kind === "ol" ? (
          <ol key={i} className="list-decimal pl-5">{b.items.map((l, j) => <li key={j}><Spans parts={l} /></li>)}</ol>
        ) : (
          <ul key={i} className="list-disc pl-5">{b.items.map((l, j) => <li key={j}><Spans parts={l} /></li>)}</ul>
        ),
      )}
    </div>
  )
}

function SuppressPanel({ f, scanId, onChanged }: { f: FindingFull; scanId: number; onChanged: () => void }) {
  const [form, setForm] = useState(false)
  const [status, setStatus] = useState<Suppression["status"]>("false_positive")
  const [reason, setReason] = useState("")
  const [days, setDays] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")

  useEffect(() => {
    setForm(false)
    setStatus("false_positive")     // the next finding starts from the defaults, not the last one's choice
    setReason("")
    setDays("")
    setError("")
  }, [f.id])

  const url = `/api/history/${scanId}/findings/${encodeURIComponent(f.id)}/suppress`
  const send = async (init: RequestInit) => {
    setBusy(true)
    setError("")
    try {
      await api(url, init)
      setForm(false)
      setReason("")
      onChanged()
    } catch (e) {
      setError(e instanceof Error && e.message ? e.message : "The local API did not answer.")
    } finally {
      setBusy(false)
    }
  }

  const s = f.suppressed
  if (s) {
    return (
      <Part title="Suppressed">
        <div className="well grid gap-2 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Tag tone="caution">{SUPPRESS_WORD[s.status]}</Tag>
            <Button variant="secondary" size="sm" disabled={busy} onClick={() => send({ method: "DELETE" })}>
              Undo suppression
            </Button>
          </div>
          <p className="whitespace-pre-wrap text-body [overflow-wrap:anywhere]">{s.reason}</p>
          <p className="text-label text-mute">
            Since {when(s.created)} · {s.expires ? `until ${when(s.expires)}` : "until you undo it"} · applies to every scan of this target
          </p>
          {error && (
            <p role="alert" className="text-label font-medium text-danger-ink">
              {error}
            </p>
          )}
        </div>
      </Part>
    )
  }

  if (!form) {
    return (
      <Part title="Suppress">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-label text-mute">Not a real problem, or an accepted risk? Hide it from counts, reports and Compare.</p>
          <Button variant="secondary" size="sm" onClick={() => setForm(true)}>
            <ShieldOff aria-hidden="true" />
            Suppress…
          </Button>
        </div>
      </Part>
    )
  }

  return (
    <Part title="Suppress">
      <form
        className="well grid gap-3 p-3.5"
        onSubmit={(e) => {
          e.preventDefault()
          void send({ method: "POST", body: JSON.stringify({ status, reason, expires_days: days ? Number(days) : null }) })
        }}
      >
        <fieldset className="grid gap-1">
          <legend className="text-label font-semibold text-paper">Why</legend>
          {(["false_positive", "accepted"] as const).map((k) => (
            <label key={k} className="flex min-h-11 cursor-pointer items-center gap-3 border-b border-line last:border-b-0">
              <input type="radio" name="suppress-status" checked={status === k} onChange={() => setStatus(k)} className="size-4 accent-[var(--primary)]" />
              <span>{SUPPRESS_WORD[k]}</span>
            </label>
          ))}
        </fieldset>
        <div className="grid gap-1">
          <label htmlFor="suppress-reason" className="text-label font-semibold text-paper">
            Reason (required)
          </label>
          <textarea
            id="suppress-reason"
            className={`${FIELD} min-h-20 py-2`}
            value={reason}
            maxLength={REASON_MAX}
            onChange={(e) => setReason(e.target.value)}
            placeholder="For example: test fixture, not reachable from the internet, fix planned for next release"
          />
        </div>
        <div className="grid gap-1">
          <label htmlFor="suppress-days" className="text-label font-semibold text-paper">
            Expires
          </label>
          <select id="suppress-days" className={`${FIELD} h-9`} value={days} onChange={(e) => setDays(e.target.value)}>
            <option value="">Never (until I undo it)</option>
            <option value="30">In 30 days</option>
            <option value="90">In 90 days</option>
            <option value="365">In a year</option>
          </select>
        </div>
        {error && (
          <p role="alert" className="text-label font-medium text-danger-ink">
            {error}
          </p>
        )}
        <div className="flex gap-2">
          <Button type="submit" size="sm" disabled={busy || !reason.trim()}>
            Suppress
          </Button>
          <Button type="button" variant="ghost" size="sm" disabled={busy} onClick={() => setForm(false)}>
            Cancel
          </Button>
        </div>
      </form>
    </Part>
  )
}

function FixPromptPanel({ f }: { f: FindingFull }) {
  const [open, setOpen] = useState(false)
  const [withEvidence, setWithEvidence] = useState(false)
  const [copied, setCopied] = useState<"" | "yes" | "no">("")

  useEffect(() => {
    setOpen(false)
    setWithEvidence(false)
    setCopied("")
  }, [f.id])

  const text = fixPrompt(f, withEvidence)
  const copyNow = () => {
    navigator.clipboard.writeText(text).then(
      () => setCopied("yes"),
      () => setCopied("no"),
    )
  }

  if (!open) {
    return (
      <Part title="AI fix prompt">
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={copyNow}>
            {copied === "yes" ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
            {copied === "yes" ? "Copied fix prompt" : "Copy AI fix prompt"}
          </Button>
          <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
            Preview prompt
          </Button>
          {copied === "no" && (
            <span role="status" className="text-label text-danger-ink">
              Copy failed — open Preview to copy manually
            </span>
          )}
        </div>
        <p className="text-label text-mute">Built locally in your browser to paste into a coding AI. Nothing is sent from here.</p>
      </Part>
    )
  }

  return (
    <Part title="AI fix prompt">
      <div className="well grid gap-2.5 p-3.5">
        {f.evidence && (
          <label className="flex min-h-9 cursor-pointer items-center gap-2.5 text-label">
            <Checkbox
              checked={withEvidence}
              onChange={(e) => {
                setWithEvidence(e.target.checked)
                setCopied("")
              }}
            />
            <span>Include raw evidence (may contain secrets)</span>
          </label>
        )}
        <textarea
          readOnly
          aria-label="Fix prompt"
          className={`${FIELD} min-h-40 py-2 font-mono text-label`}
          value={text}
          onFocus={(e) => e.currentTarget.select()}
        />
        <div className="flex items-center gap-2">
          <Button size="sm" onClick={copyNow}>
            {copied === "yes" ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
            {copied === "yes" ? "Copied" : "Copy"}
          </Button>
          <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
            Hide
          </Button>
          <span role="status" className="text-label text-mute">
            {copied === "no" ? "Copy failed: select the text and press Ctrl+C" : ""}
          </span>
        </div>
      </div>
    </Part>
  )
}

interface AIPreview {
  host: string
  model: string
  consented: boolean
  text: string
}

function ExplainPanel({ f, scanId }: { f: FindingFull; scanId: number }) {
  const [preview, setPreview] = useState<AIPreview | null>(null)
  const [answer, setAnswer] = useState<{ text: string; model: string; host: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")

  useEffect(() => {
    setPreview(null)
    setAnswer(null)
    setError("")
  }, [f.id])

  const ids = { scan_id: scanId, finding_id: f.id }
  const run = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError("")
    try {
      await fn()
    } catch (e) {
      setError(e instanceof Error && e.message ? e.message : "The local API did not answer.")
    } finally {
      setBusy(false)
    }
  }
  const send = (consent_host?: string) =>
    run(async () => {
      setAnswer(await api("/api/ai/explain", { method: "POST", body: JSON.stringify({ ...ids, consent_host }) }))
      setPreview(null)
    })
  const start = () =>
    run(async () => {
      const p = await api<AIPreview>("/api/ai/prompt", { method: "POST", body: JSON.stringify(ids) })
      if (p.consented) {
        setAnswer(await api("/api/ai/explain", { method: "POST", body: JSON.stringify(ids) }))
      } else {
        setPreview(p)
      }
    })

  return (
    <Part title="AI explanation">
      {answer ? (
        <div className="well grid gap-2 p-3.5">
          <p className="text-label font-semibold text-mute">
            AI-generated, may be wrong · {answer.model} via {answer.host}
          </p>
          <Reply text={answer.text} />
        </div>
      ) : preview ? (
        <div className="well grid gap-2.5 p-3.5">
          <p className="text-label">
            This text will be sent to <span className="font-mono font-semibold text-primary-ink">{preview.host || "no provider set"}</span>
            {preview.model && <> (model {preview.model})</>}. Evidence is never sent. You are asked once per provider.
          </p>
          <textarea readOnly aria-label="Text that will be sent" className={`${FIELD} min-h-36 py-2 font-mono text-label`} value={preview.text} />
          <div className="flex gap-2">
            <Button size="sm" disabled={busy || !preview.host} onClick={() => send(preview.host)}>
              Send to {preview.host || "provider"}
            </Button>
            <Button variant="ghost" size="sm" disabled={busy} onClick={() => setPreview(null)}>
              Cancel
            </Button>
          </div>
        </div>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-label text-mute">Ask the AI provider from Settings to explain this finding in plain language.</p>
          <Button variant="secondary" size="sm" disabled={busy} onClick={start}>
            <Sparkles aria-hidden="true" />
            {busy ? "Asking…" : "Explain with AI"}
          </Button>
        </div>
      )}
      {error && (
        <p role="alert" className="text-label font-medium text-danger-ink">
          {error}
        </p>
      )}
    </Part>
  )
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="grid gap-2">
      <h3 className="caps">{title}</h3>
      {children}
    </section>
  )
}

function Ext({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className="break-all font-medium text-primary-ink underline">
      {children}
    </a>
  )
}

/** Shared finding workbench body used both inside the docked Results inspector and the mobile/Compare slide-over drawer. */
export function FindingDetail({
  finding,
  fixNumber,
  scanId,
  banner,
  onChanged,
  onClose,
  inDialog = false,
}: {
  finding: FindingFull
  fixNumber?: number
  scanId: number
  banner?: ReactNode
  onChanged: () => void
  onClose?: () => void
  inDialog?: boolean
}) {
  const [showEvidence, setShowEvidence] = useState(false)
  useEffect(() => setShowEvidence(false), [finding.id])

  const place = placeOf(finding)
  const refs = (finding.references ?? []).map((r) => ({ raw: r, href: safeUrl(r) }))
  const cwes = (finding.cwe_ids ?? []).filter(Boolean)
  const cves = (finding.cve_ids ?? []).filter(Boolean)
  const tools = toolsOf(finding)
  const weakness = cwes[0] || cves[0] || finding.owasp_category || finding.rule_id || "—"

  return (
    <div className="flex flex-col">
      <div className="sticky top-0 z-10 flex items-center gap-2.5 border-b border-line bg-panel/95 px-5 py-3.5 backdrop-blur-xs">
        <span className={cn("inline-block rounded-sm px-2 py-0.5 text-[11px] font-extrabold uppercase tracking-[0.06em]", SEV_SOFT[finding.severity])}>
          {finding.severity}
        </span>
        <span className="font-mono text-label text-mute">
          {fixNumber !== undefined ? `Fix #${String(fixNumber).padStart(2, "0")} · ` : ""}
          {finding.id}
        </span>
        {finding.known_exploited && (
          <span className="rounded-sm bg-danger px-1.5 py-0.5 text-[10.5px] font-extrabold uppercase tracking-[0.05em] text-danger-fg">
            CISA KEV
          </span>
        )}
        {finding.suppressed && <Tag tone="caution">{SUPPRESS_WORD[finding.suppressed.status]}</Tag>}
        {onClose && (
          <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close details" className="ml-auto size-8">
            <X aria-hidden="true" />
          </Button>
        )}
      </div>

      {banner}

      <div className="grid gap-5 p-5">
        <div className="grid gap-2.5">
          {inDialog ? (
            <DialogTitle className="min-w-0 text-[18px] leading-snug [overflow-wrap:anywhere]">{finding.title}</DialogTitle>
          ) : (
            <h2 className="min-w-0 text-[18px] font-bold leading-snug tracking-[-0.015em] text-paper [overflow-wrap:anywhere]">{finding.title}</h2>
          )}
          {inDialog ? (
            <DialogDescription id="finding-sub" className="well break-all px-3 py-2 font-mono text-label text-primary-ink">
              {place || "No location reported"}
            </DialogDescription>
          ) : (
            <div className="well break-all px-3 py-2 font-mono text-label text-primary-ink">{place || "No location reported"}</div>
          )}
        </div>

        {/* 3-up technical snapshot */}
        <div className="grid grid-cols-3 gap-2.5">
          <div className="well px-3 py-2.5">
            <div className="caps text-[10px]">CVSS / EPSS</div>
            <div className="mt-1 truncate font-semibold tabular-nums text-paper">
              {finding.cvss_score !== null ? finding.cvss_score.toFixed(1) : "—"}
              {finding.epss !== undefined ? ` · ${epssText(finding.epss)}` : ""}
            </div>
          </div>
          <div className="well px-3 py-2.5">
            <div className="caps text-[10px]">Classification</div>
            <div className="mt-1 truncate font-mono text-label font-semibold text-paper" title={weakness}>
              {weakness}
            </div>
          </div>
          <div className="well px-3 py-2.5">
            <div className="caps text-[10px]">Detected by</div>
            <div className="mt-1 truncate font-semibold text-paper" title={tools.join(", ")}>
              {tools.join(", ") || "—"}
            </div>
          </div>
        </div>

        <Part title="How to fix">
          <div className="well p-3.5">
            <p className="whitespace-pre-wrap text-body text-paper [overflow-wrap:anywhere]">
              {finding.remediation || "The tool gave no fix advice for this finding."}
            </p>
          </div>
        </Part>

        {finding.description && finding.description !== finding.title && (
          <Part title="Why it matters">
            <div className="well p-3.5">
              <p className="whitespace-pre-wrap text-body text-mute [overflow-wrap:anywhere]">{finding.description}</p>
            </div>
          </Part>
        )}

        <FixPromptPanel f={finding} />

        <ExplainPanel f={finding} scanId={scanId} />

        {(finding.rule_id || finding.owasp_category || cwes.length > 0 || cves.length > 0 || finding.known_exploited || finding.epss !== undefined) && (
          <Part title="Technical details">
            <dl className="well grid grid-cols-[7.5rem_1fr] gap-x-3 gap-y-1.5 p-3.5 text-label">
              {finding.rule_id && (
                <>
                  <dt className="text-mute">Rule</dt>
                  <dd className="break-all font-mono text-paper">{finding.rule_id}</dd>
                </>
              )}
              {finding.owasp_category && (
                <>
                  <dt className="text-mute">OWASP Top 10</dt>
                  <dd className="text-paper">{finding.owasp_category}</dd>
                </>
              )}
              {cwes.length > 0 && (
                <>
                  <dt className="text-mute">CWE</dt>
                  <dd>
                    <Dotted items={cwes.map((c) => (cweUrl(c) ? <Ext key={c} href={cweUrl(c)!}>{c}</Ext> : <span key={c}>{c}</span>))} />
                  </dd>
                </>
              )}
              {cves.length > 0 && (
                <>
                  <dt className="text-mute">CVE</dt>
                  <dd>
                    <Dotted items={cves.map((c) => (cveUrl(c) ? <Ext key={c} href={cveUrl(c)!}>{c}</Ext> : <span key={c}>{c}</span>))} />
                  </dd>
                </>
              )}
              {finding.known_exploited && (
                <>
                  <dt className="text-mute">Known exploited</dt>
                  <dd className="font-semibold text-danger-ink">CISA KEV{finding.kev_added ? `, added ${finding.kev_added}` : ""}</dd>
                </>
              )}
              {finding.epss !== undefined && (
                <>
                  <dt className="text-mute">EPSS (30d)</dt>
                  <dd className="tabular-nums text-paper">{epssText(finding.epss)} chance of exploitation</dd>
                </>
              )}
            </dl>
          </Part>
        )}

        {finding.evidence && (
          <Part title="Raw evidence">
            {showEvidence ? (
              <div className="grid gap-2">
                <div className="flex justify-end">
                  <Button variant="ghost" size="sm" onClick={() => setShowEvidence(false)}>
                    <EyeOff aria-hidden="true" />
                    Hide evidence
                  </Button>
                </div>
                <pre
                  className="well max-h-80 overflow-auto whitespace-pre-wrap p-3 font-mono text-label text-paper [overflow-wrap:anywhere]"
                  tabIndex={0}
                >
                  {finding.evidence.slice(0, EVIDENCE_CAP)}
                </pre>
                {finding.evidence.length > EVIDENCE_CAP && (
                  <p className="text-label text-mute">Cut at {EVIDENCE_CAP.toLocaleString()} characters.</p>
                )}
              </div>
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="text-label text-mute">Raw scanner output. May contain secrets or session tokens found on the target.</p>
                <Button variant="secondary" size="sm" onClick={() => setShowEvidence(true)}>
                  <Eye aria-hidden="true" />
                  Show evidence
                </Button>
              </div>
            )}
          </Part>
        )}

        {refs.length > 0 && (
          <Part title="References">
            <ul className="well grid gap-1.5 p-3.5 text-label">
              {refs.map((r) => (
                <li key={r.raw} className="break-all">
                  {r.href ? <Ext href={r.href}>{r.raw}</Ext> : <span className="text-mute">{r.raw}</span>}
                </li>
              ))}
            </ul>
          </Part>
        )}

        <div className="border-t border-line pt-4">
          <SuppressPanel f={finding} scanId={scanId} onChanged={onChanged} />
        </div>
      </div>
    </div>
  )
}

/** Slide-over finding drawer for narrow screens and History Compare. */
export function FindingDrawer({
  finding,
  fixNumber,
  scanId,
  banner,
  onChanged,
  onClose,
}: {
  finding: FindingFull | null
  fixNumber?: number
  scanId: number
  banner?: ReactNode
  onChanged: () => void
  onClose: () => void
}) {
  const opener = useRef<HTMLElement | null>(null)

  return (
    <Dialog open={!!finding} onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        aria-describedby={finding ? "finding-sub" : undefined}
        onOpenAutoFocus={() => {
          opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
        }}
        onCloseAutoFocus={(e) => {
          e.preventDefault()
          if (opener.current?.isConnected) opener.current.focus()
        }}
        className="left-auto right-0 top-0 h-full w-[min(38rem,100vw)] max-w-none translate-x-0 translate-y-0 overflow-y-auto rounded-none border-y-0 border-r-0"
      >
        {finding && <FindingDetail finding={finding} fixNumber={fixNumber} scanId={scanId} banner={banner} onChanged={onChanged} onClose={onClose} inDialog />}
      </DialogContent>
    </Dialog>
  )
}
