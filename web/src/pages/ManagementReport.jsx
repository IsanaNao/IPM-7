import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'
import { Card, Empty, ErrorBox, Loading, RiskBadge, useApi } from '../components/ui.jsx'
import { RISK, RISK_LEVELS, deadlineText, formatDate } from '../labels.js'

const PERIODS = { 7: 'Letzte 7 Tage', 30: 'Letzte 30 Tage', 90: 'Letzte 90 Tage', 365: 'Letztes Jahr' }
const ASSESSMENT = {
  angespannt: { text: 'Angespannt', tone: 'bad' },
  erhoeht: { text: 'Erhöht', tone: 'warn' },
  stabil: { text: 'Stabil', tone: 'good' },
  ruhig: { text: 'Ruhig', tone: 'good' },
}

function Stat({ title, value, tone }) {
  return (
    <div className="stat">
      <span className={`stat-value ${tone ? `tone-${tone}` : ''}`}>{value ?? '–'}</span>
      <span className="stat-title">{title}</span>
    </div>
  )
}

// Nur das Markdown, das M4 fuer das Memo erzeugt: Ueberschriften, Listen, **fett**, _kursiv_
function inline(text) {
  return text.split(/(\*\*[^*]+\*\*|_[^_]+_$)/).map((part, i) => {
    if (part.startsWith('**') && part.endsWith('**')) return <strong key={i}>{part.slice(2, -2)}</strong>
    if (part.length > 1 && part.startsWith('_') && part.endsWith('_')) return <em key={i}>{part.slice(1, -1)}</em>
    return part
  })
}

function Memo({ markdown }) {
  const blocks = []
  let list = null
  for (const line of markdown.split('\n')) {
    const item = line.match(/^(?:- |\d+\. )(.*)$/)
    if (item) {
      if (!list) blocks.push((list = { type: line.startsWith('-') ? 'ul' : 'ol', items: [] }))
      list.items.push(item[1])
      continue
    }
    if (list && line.startsWith('   ')) {
      list.items[list.items.length - 1] += `\n${line.trim()}`
      continue
    }
    list = null
    if (line.startsWith('## ')) blocks.push({ type: 'h3', text: line.slice(3) })
    else if (line.startsWith('# ')) blocks.push({ type: 'h2', text: line.slice(2) })
    else if (line.trim()) blocks.push({ type: 'p', text: line })
  }
  return (
    <div className="memo">
      {blocks.map((b, i) => {
        if (b.type === 'ul' || b.type === 'ol') {
          const Tag = b.type
          return <Tag key={i}>{b.items.map((t, j) => <li key={j}>{t.split('\n').map((l, k) => <div key={k}>{inline(l)}</div>)}</li>)}</Tag>
        }
        const Tag = b.type
        return <Tag key={i}>{inline(b.text)}</Tag>
      })}
    </div>
  )
}

function download(markdown, days) {
  const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `lagebericht-${new Date().toISOString().slice(0, 10)}-${days}d.md`
  a.click()
  URL.revokeObjectURL(url)
}

export default function ManagementReport() {
  const { can } = useAuth()
  const [searchParams, setSearchParams] = useSearchParams()
  const days = PERIODS[searchParams.get('days')] ? searchParams.get('days') : '7'
  const { data, error, loading } = useApi('/api/management-report', { days })
  const [sending, setSending] = useState(false)
  const [sendResult, setSendResult] = useState(null)
  const [sendError, setSendError] = useState(null)
  const [copied, setCopied] = useState(false)

  async function send() {
    if (!window.confirm('Lagebericht an alle aktiven Empfänger für Management und Geschäftsführung senden?')) return
    setSending(true)
    setSendError(null)
    setSendResult(null)
    try {
      setSendResult(await api('/api/management-report/send', { method: 'POST', params: { days } }))
    } catch (err) {
      setSendError(err)
    } finally {
      setSending(false)
    }
  }

  async function copy() {
    await navigator.clipboard.writeText(data.memo_markdown)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  const assessment = data && ASSESSMENT[data.assessment]
  return (
    <>
      <header className="page-header page-header-actions">
        <div>
          <h1>Lagebericht</h1>
          <p className="muted">Zusammenfassung für Management und Geschäftsführung: offene Risiken, Fristen und was sich im Zeitraum getan hat.</p>
        </div>
        <div className="row no-print">
          <select value={days} onChange={(e) => setSearchParams({ days: e.target.value })} aria-label="Zeitraum">
            {Object.entries(PERIODS).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
          </select>
          {data && <button className="btn" onClick={() => window.print()}>Drucken</button>}
          {data && <button className="btn" onClick={() => download(data.memo_markdown, days)}>Als Markdown</button>}
          {data && <button className="btn" onClick={copy}>{copied ? 'Kopiert' : 'Text kopieren'}</button>}
          {data && can('admin') && (
            <button className="btn btn-primary" onClick={send} disabled={sending}
                    title="An die Empfänger der Zielgruppen Management und Geschäftsführung (Seite Benachrichtigungen)">
              {sending ? 'Sende …' : 'An Management senden'}
            </button>
          )}
        </div>
      </header>
      <ErrorBox error={error || sendError} />
      {sendResult && (
        <div className={`alert ${sendResult.results.every((r) => r.ok) ? 'alert-ok' : 'alert-warn'}`} role="status">
          An {sendResult.sent} von {sendResult.results.length} Empfängern verschickt.
          {sendResult.results.filter((r) => !r.ok).map((r) => <div key={r.recipient_id} className="small">{r.name}: {r.error}</div>)}
        </div>
      )}
      {loading && !data && <Loading />}

      {data && (
        <>
          <div className="stats">
            <Stat title="Gesamtlage" value={assessment?.text} tone={assessment?.tone} />
            <Stat title="Offene Treffer" value={data.findings.open} />
            <Stat title="Kritisch / Hoch" value={`${data.open_by_level.critical} / ${data.open_by_level.high}`}
                  tone={data.open_by_level.critical ? 'bad' : data.open_by_level.high ? 'warn' : null} />
            <Stat title="Fristen überschritten" value={data.findings.overdue} tone={data.findings.overdue ? 'bad' : 'good'} />
            <Stat title="Im Zeitraum erledigt" value={data.resolved_total + data.worked_off} tone="good" />
            <Stat title="Neue Meldungen" value={data.reports.new} />
          </div>

          <div className="grid-2">
            <Card title="Memo">
              <Memo markdown={data.memo_markdown} />
            </Card>
            <div className="stack">
              <Card title="Offene Treffer nach Stufe">
                <table className="table">
                  <tbody>
                    {RISK_LEVELS.map((l) => (
                      <tr key={l}>
                        <td><RiskBadge level={l} /></td>
                        <td className="num"><Link to={`/findings?min_risk=${l}&status=todo`}>{data.open_by_level[l]}</Link></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </Card>
              <Card title="Am stärksten betroffen">
                {data.top_assets.length === 0 ? <Empty>Keine offenen Treffer.</Empty> : (
                  <table className="table">
                    <tbody>
                      {data.top_assets.map((a) => (
                        <tr key={a.asset_id}>
                          <td>{a.asset_name}<div className="muted small">{a.asset_key}{a.internet_exposed && ' · aus dem Internet erreichbar'}</div></td>
                          <td><RiskBadge level={a.highest_risk_level} /></td>
                          <td className="num"><Link to={`/findings?q=${encodeURIComponent(a.asset_key)}`}>{a.findings}</Link></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Card>
            </div>
          </div>

          <Card title="Wichtigste Risiken">
            {data.top_risks.length === 0 ? <Empty>Keine offenen Treffer.</Empty> : (
              <table className="table">
                <thead><tr><th>Risiko</th><th>Schwachstelle</th><th>System</th><th>Frist</th><th>Einschätzung für das Management</th></tr></thead>
                <tbody>
                  {data.top_risks.map((t) => (
                    <tr key={t.match_id}>
                      <td><RiskBadge level={t.risk_level} /> <span className="muted small">{Math.round(t.risk_score)}</span></td>
                      <td><Link to={`/findings/${t.match_id}`}>{t.cve_id || t.title}</Link></td>
                      <td>{t.asset_name}<div className="muted small">{t.component_name} {t.component_version}</div></td>
                      <td className={t.deadline_at && new Date(t.deadline_at) < new Date() ? 'tone-bad' : ''}>{deadlineText(t.deadline_at)}</td>
                      <td className="small">{t.management_text || <span className="muted">–</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
          <p className="muted small">
            Zeitraum {formatDate(data.period_start)} bis {formatDate(data.period_end)}. „Neue Meldungen“ zählt, was Argos im Zeitraum erfasst hat.
            Stufen: {RISK_LEVELS.map((l) => RISK[l]).join(', ')}.
          </p>
        </>
      )}
    </>
  )
}
