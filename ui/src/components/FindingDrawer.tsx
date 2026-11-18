import { X } from "lucide-react"
import { useEffect, useRef, useState, type ReactNode } from "react"
import { SignalBand } from "@/components/SignalBand"
import { Dotted, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { fixPrompt } from "@/lib/fixPrompt"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog"
import { api } from "@/lib/api"
import { SEV_LEVEL, SEV_WORD } from "@/lib/severity"
import { cveUrl, cweUrl, epssText, placeOf, safeUrl, SUPPRESS_WORD, toolsOf, type FindingFull, type Suppression } from "@/lib/results"

const EVIDENCE_CAP = 20000 // a scanner can attach a whole response body
const REASON_MAX = 500 // the API refuses more
const FIELD = "w-full min-w-0 rounded-md border border-field bg-well px-3 text-body text-paper placeholder:text-mute hover:border-mute"

const when = (unix: number) => new Date(unix * 1000).toLocaleDateString()

/** Mark a finding as a false positive or an accepted risk (it applies to every scan of the same target and folder),
 *  or undo that. The reason is required: it is the audit trail. */
function SuppressPanel({ f, scanId, onChanged }: { f: FindingFull; scanId: number; onChanged: () => void }) {
  const [form, setForm] = useState(false)
  const [status, setStatus] = useState<Suppression["status"]>("false_positive")
  const [reason, setReason] = useState("")
  const [days, setDays] = useState("") // "" = until undone
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  useEffect(() => {
    setForm(false)
    setReason("")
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
        <p className="font-semibold">{SUPPRESS_WORD[s.status]}</p>
        <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{s.reason}</p>
        <p className="text-label text-mute">
          Since {when(s.created)} · {s.expires ? `until ${when(s.expires)}` : "until you undo it"} · applies to every scan of this target
        </p>
        {error && (
          <p role="alert" className="text-label text-danger-ink">
            {error}
          </p>
        )}
        <div>
          <Button variant="secondary" size="sm" disabled={busy} onClick={() => send({ method: "DELETE" })}>
            Undo suppression
          </Button>
        </div>
      </Part>
    )
  }
  if (!form) {
    return (
      <Part title="Suppress">
        <p className="text-label text-mute">Not a real problem, or a risk you accept? Hide it from counts, reports and Compare.</p>
        <div>
          <Button variant="secondary" size="sm" onClick={() => setForm(true)}>
            Suppress…
          </Button>
        </div>
      </Part>
    )
  }
  return (
    <Part title="Suppress">
      <form
        className="grid gap-3"
        onSubmit={(e) => {
          e.preventDefault()
          void send({ method: "POST", body: JSON.stringify({ status, reason, expires_days: days ? Number(days) : null }) })
        }}
      >
        <fieldset className="grid gap-1">
          <legend className="text-label font-semibold">Why</legend>
          {(["false_positive", "accepted"] as const).map((k) => (
            <label key={k} className="flex min-h-11 cursor-pointer items-center gap-3 border-b border-line">
              <input type="radio" name="suppress-status" checked={status === k} onChange={() => setStatus(k)} className="size-5 accent-[var(--primary)]" />
              {SUPPRESS_WORD[k]}
            </label>
          ))}
        </fieldset>
        <div className="grid gap-1">
          <label htmlFor="suppress-reason" className="text-label font-semibold">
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
          <label htmlFor="suppress-days" className="text-label font-semibold">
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
          <p role="alert" className="text-label text-danger-ink">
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

/** A ready prompt for a coding AI, built in the browser from this finding. Shown and copied; never sent anywhere. */
function FixPromptPanel({ f }: { f: FindingFull }) {
  const [open, setOpen] = useState(false)
  const [withEvidence, setWithEvidence] = useState(false)
  const [copied, setCopied] = useState<"" | "yes" | "no">("")
  useEffect(() => {
    setOpen(false)
    setWithEvidence(false)
    setCopied("")
  }, [f.id])
  if (!open) {
    return (
      <Part title="Fix prompt">
        <p className="text-label text-mute">Build a prompt you can paste into a coding AI. Nothing is sent from here.</p>
        <div>
          <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
            Show fix prompt
          </Button>
        </div>
      </Part>
    )
  }
  const text = fixPrompt(f, withEvidence)
  return (
    <Part title="Fix prompt">
      {f.evidence && (
        <label className="flex min-h-11 cursor-pointer items-center gap-3">
          <Checkbox
            checked={withEvidence}
            onChange={(e) => {
              setWithEvidence(e.target.checked)
              setCopied("")
            }}
          />
          <span>Include the evidence (it can contain secrets)</span>
        </label>
      )}
      <textarea readOnly aria-label="Fix prompt" className={`${FIELD} min-h-40 py-2 font-mono text-label`} value={text} onFocus={(e) => e.currentTarget.select()} />
      <div className="flex items-center gap-2">
        <Button
          size="sm"
          onClick={() => {
            navigator.clipboard.writeText(text).then(
              () => setCopied("yes"),
              () => setCopied("no"),
            )
          }}
        >
          Copy
        </Button>
        <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
          Hide
        </Button>
        <span role="status" className="text-label text-mute">
          {copied === "yes" ? "Copied" : copied === "no" ? "Copy failed: select the text and press Ctrl+C" : ""}
        </span>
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

/** Plain-words explanation from the AI provider set in Settings (plan 7.2b). The server builds the text from the stored
 *  finding (never its evidence); the first send to a host shows that exact text and asks first. */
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
        <div className="grid gap-2">
          <p className="text-label font-semibold text-mute">
            AI-generated, may be wrong · {answer.model} via {answer.host}
          </p>
          <p className="whitespace-pre-wrap rounded-md border border-line bg-well px-3 py-2 [overflow-wrap:anywhere]">{answer.text}</p>
        </div>
      ) : preview ? (
        <div className="grid gap-2">
          <p className="text-label">
            This text will be sent to <span className="font-mono font-semibold">{preview.host || "no provider set"}</span>
            {preview.model && <> (model {preview.model})</>}. The evidence is never sent. You are asked once for each provider.
          </p>
          <textarea readOnly aria-label="Text that will be sent" className={`${FIELD} min-h-40 py-2 font-mono text-label`} value={preview.text} />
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
        <>
          <p className="text-label text-mute">Ask the AI provider from Settings to explain this finding in plain words.</p>
          <div>
            <Button variant="secondary" size="sm" disabled={busy} onClick={start}>
              {busy ? "Asking…" : "Explain with AI"}
            </Button>
          </div>
        </>
      )}
      {error && (
        <p role="alert" className="text-label text-danger-ink">
          {error}
        </p>
      )}
    </Part>
  )
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="grid gap-1.5">
      <h3 className="text-label font-extrabold uppercase tracking-wider text-mute">{title}</h3>
      {children}
    </section>
  )
}

function Ext({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className="break-all font-semibold text-paper underline">
      {children}
    </a>
  )
}

/** One finding as a safety label: signal word, hazard, consequence, how to avoid, then the proof. */
export function FindingDrawer({
  finding,
  scanId,
  onChanged,
  onClose,
}: {
  finding: FindingFull | null
  scanId: number
  onChanged: () => void
  onClose: () => void
}) {
  const [showEvidence, setShowEvidence] = useState(false)
  useEffect(() => setShowEvidence(false), [finding?.id])
  // Radix returns focus only to a Trigger; this drawer is opened from list rows, so keep the opener ourselves
  const opener = useRef<HTMLElement | null>(null)
  const f = finding
  const place = f ? placeOf(f) : ""
  const refs = (f?.references ?? []).map((r) => ({ raw: r, href: safeUrl(r) }))
  const cwes = (f?.cwe_ids ?? []).filter(Boolean)
  const cves = (f?.cve_ids ?? []).filter(Boolean)

  return (
    <Dialog open={!!f} onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        aria-describedby={f ? "finding-sub" : undefined}
        onOpenAutoFocus={() => {
          opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
        }}
        onCloseAutoFocus={(e) => {
          e.preventDefault()
          if (opener.current?.isConnected) opener.current.focus()
        }}
        className="left-auto right-0 top-0 h-full w-[min(34rem,100vw)] max-w-none translate-x-0 translate-y-0 overflow-y-auto rounded-none border-y-0 border-r-0"
      >
        {f && (
          <>
            {/* sticky: on a phone the drawer is full screen and the close button must not scroll away */}
            <div className="sticky top-0 z-10 flex items-stretch gap-2 border-b border-line bg-panel p-2">
              <SignalBand level={SEV_LEVEL[f.severity]} word={SEV_WORD[f.severity]} className="min-w-0 flex-1">
                {f.severity}
                <span aria-hidden="true" className="mx-2">
                  ·
                </span>
                {f.id}
              </SignalBand>
              <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close details" className="size-auto shrink-0 self-stretch px-3">
                <X aria-hidden="true" />
              </Button>
            </div>
            <div className="grid gap-5 px-5 py-5">
              <div className="grid gap-2">
                <DialogTitle className="min-w-0 [overflow-wrap:anywhere]">{f.title}</DialogTitle>
                <DialogDescription id="finding-sub" className="break-all font-mono text-label">
                  {place || "No location reported"}
                </DialogDescription>
                <div className="flex flex-wrap gap-1.5">
                  {toolsOf(f).map((t) => (
                    <Tag key={t}>{t}</Tag>
                  ))}
                </div>
              </div>

              {f.description && f.description !== f.title && (
                <Part title="What it means">
                  <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{f.description}</p>
                </Part>
              )}

              <Part title="How to fix">
                <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{f.remediation || "The tool gave no fix advice for this finding."}</p>
              </Part>

              {(f.rule_id || f.owasp_category || cwes.length > 0 || cves.length > 0 || f.cvss_score !== null || f.epss !== undefined || f.known_exploited) && (
              <Part title="Details">
                <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-1 text-label">
                  {f.rule_id && (
                    <>
                      <dt className="text-mute">Rule</dt>
                      <dd className="break-all font-mono">{f.rule_id}</dd>
                    </>
                  )}
                  {f.owasp_category && (
                    <>
                      <dt className="text-mute">OWASP Top 10</dt>
                      <dd>{f.owasp_category}</dd>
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
                  {f.cvss_score !== null && (
                    <>
                      <dt className="text-mute">CVSS</dt>
                      <dd className="tabular-nums">{f.cvss_score.toFixed(1)}</dd>
                    </>
                  )}
                  {f.known_exploited && (
                    <>
                      <dt className="text-mute">Known exploited</dt>
                      <dd>CISA KEV{f.kev_added ? `, added ${f.kev_added}` : ""}</dd>
                    </>
                  )}
                  {f.epss !== undefined && (
                    <>
                      <dt className="text-mute">EPSS</dt>
                      <dd className="tabular-nums">{epssText(f.epss)} chance of exploitation in the next 30 days</dd>
                    </>
                  )}
                </dl>
              </Part>
              )}

              {refs.length > 0 && (
                <Part title="References">
                  <ul className="grid gap-1 text-label">
                    {refs.map((r) => (
                      <li key={r.raw} className="break-all">
                        {r.href ? <Ext href={r.href}>{r.raw}</Ext> : <span className="text-mute">{r.raw}</span>}
                      </li>
                    ))}
                  </ul>
                </Part>
              )}

              {f.evidence && (
                <Part title="Evidence">
                  {showEvidence ? (
                    <>
                      <pre className="max-h-80 overflow-auto whitespace-pre-wrap [overflow-wrap:anywhere] rounded-md border border-line bg-well px-3 py-2" tabIndex={0}>
                        {f.evidence.slice(0, EVIDENCE_CAP)}
                      </pre>
                      {f.evidence.length > EVIDENCE_CAP && <p className="text-label text-mute">Cut at {EVIDENCE_CAP.toLocaleString()} characters.</p>}
                    </>
                  ) : (
                    <div className="grid gap-2">
                      <p className="text-label text-mute">Raw output from the tool. It can contain secrets or session data found on the target.</p>
                      <div>
                        <Button variant="secondary" size="sm" onClick={() => setShowEvidence(true)}>
                          Show evidence
                        </Button>
                      </div>
                    </div>
                  )}
                </Part>
              )}

              <ExplainPanel f={f} scanId={scanId} />

              <FixPromptPanel f={f} />

              <SuppressPanel f={f} scanId={scanId} onChanged={onChanged} />
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}
