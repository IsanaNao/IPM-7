import { useState } from 'react'
import { api } from '../api.js'
import { Card, Empty, ErrorBox, Loading, RiskBadge, useApi } from '../components/ui.jsx'
import { AUDIENCE, RISK, RISK_LEVELS, label } from '../labels.js'

const TIMING = { immediate: 'sofort', daily: 'täglich gesammelt', weekly: 'wöchentlich gesammelt' }

// Art des Empfaengers = Kanal (+ Format bei Webhooks)
const KINDS = {
  email: { label: 'E-Mail', channel: 'email', field: 'E-Mail-Adresse', placeholder: 'soc@firma.de' },
  telegram: { label: 'Telegram', channel: 'telegram', field: 'Chat-ID', placeholder: '-1001234567890 oder @kanalname' },
  discord: { label: 'Discord', channel: 'webhook', format: 'discord', field: 'Webhook-URL', placeholder: 'https://discord.com/api/webhooks/…' },
  teams: { label: 'Microsoft Teams', channel: 'webhook', format: 'teams', field: 'Webhook-URL', placeholder: 'https://…webhook.office.com/…' },
  slack: { label: 'Slack', channel: 'webhook', format: 'slack', field: 'Webhook-URL', placeholder: 'https://hooks.slack.com/services/…' },
  mattermost: { label: 'Mattermost', channel: 'webhook', format: 'mattermost', field: 'Webhook-URL', placeholder: 'https://…/hooks/…' },
  webhook: { label: 'Webhook (allgemein)', channel: 'webhook', format: 'generic', field: 'Webhook-URL', placeholder: 'https://…' },
}

function kindOf(recipient) {
  if (recipient.channel !== 'webhook') return recipient.channel
  return recipient.webhook_format === 'generic' ? 'webhook' : recipient.webhook_format
}

// "ab Hoch" heisst: Hoch und Kritisch
function receives(recipient, level) {
  return RISK_LEVELS.indexOf(level) <= RISK_LEVELS.indexOf(recipient.min_risk_level)
}

const MIN_LEVEL_TEXT = {
  critical: 'nur Kritisch',
  high: 'ab Hoch',
  medium: 'ab Mittel',
  low: 'ab Niedrig',
  info: 'alles',
}

// ---------------------------------------------------------------- Uebersicht

function Overview({ recipients }) {
  const active = recipients.filter((r) => r.is_active)
  return (
    <Card title="Wer bekommt was?">
      {active.length === 0 ? (
        <Empty>Noch niemand. Ohne Empfänger wird bei neuen Treffern niemand benachrichtigt.</Empty>
      ) : (
        <dl className="who-gets">
          {RISK_LEVELS.map((level) => {
            const list = active.filter((r) => receives(r, level))
            return (
              <div key={level}>
                <dt><RiskBadge level={level} /></dt>
                <dd>
                  {list.length === 0 ? <span className="muted">niemand</span> : list.map((r) => (
                    <span key={r.id} className="chip">
                      {r.name} <span className="muted">· {KINDS[kindOf(r)].label}{r.timing !== 'immediate' && `, ${TIMING[r.timing]}`}</span>
                    </span>
                  ))}
                </dd>
              </div>
            )
          })}
        </dl>
      )}
    </Card>
  )
}

// ---------------------------------------------------------------- Formular

const EMPTY = { name: '', kind: 'email', address: '', audience: 'it_security', min_risk_level: 'high', timing: 'immediate', notify_resolved: false }

function RecipientForm({ initial, onCancel, onSaved }) {
  const editing = Boolean(initial.id)
  const startKind = editing ? kindOf(initial) : EMPTY.kind
  const [form, setForm] = useState(editing
    ? { ...EMPTY, ...initial, kind: startKind, address: initial.channel === 'webhook' ? '' : initial.address }
    : EMPTY)
  const [error, setError] = useState(null)
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })
  const kind = KINDS[form.kind]
  // Die gespeicherte Webhook-URL kommt nur gekuerzt zurueck: leer lassen = unveraendert (nur ohne Kanalwechsel)
  const keepsWebhook = editing && initial.channel === 'webhook' && kind.channel === 'webhook'

  async function submit(event) {
    event.preventDefault()
    setError(null)
    const body = {
      name: form.name.trim(), audience: form.audience, min_risk_level: form.min_risk_level,
      timing: form.timing, notify_resolved: form.notify_resolved,
    }
    if (kind.channel === 'webhook') body.webhook_format = kind.format
    const address = form.address.trim()
    if (!editing || address || kind.channel !== initial.channel) {
      body.channel = kind.channel
      body.address = address
    }
    try {
      await api(editing ? `/api/recipients/${initial.id}` : '/api/recipients', { method: editing ? 'PATCH' : 'POST', body })
      onSaved()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <form onSubmit={submit} className="form-grid recipient-form">
      <ErrorBox error={error} />
      <label className="field"><span>Name</span>
        <input value={form.name} onChange={set('name')} required maxLength={200} placeholder="z. B. SOC-Team oder Discord #alarme" /></label>
      <label className="field"><span>Art</span>
        <select value={form.kind} onChange={set('kind')}>
          {Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </select></label>
      <label className="field"><span>{kind.field}{keepsWebhook && ` (gesetzt: ${initial.address})`}</span>
        <input value={form.address} onChange={set('address')} required={!keepsWebhook}
               type={kind.channel === 'email' ? 'email' : kind.channel === 'webhook' ? 'url' : 'text'}
               placeholder={keepsWebhook ? 'leer lassen = unverändert' : kind.placeholder} /></label>
      <label className="field"><span>Benachrichtigen</span>
        <select value={form.min_risk_level} onChange={set('min_risk_level')}>
          {RISK_LEVELS.map((l) => <option key={l} value={l}>{MIN_LEVEL_TEXT[l]}</option>)}
        </select></label>
      <label className="field"><span>Wann</span>
        <select value={form.timing} onChange={set('timing')}>
          {Object.entries(TIMING).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
        </select></label>
      <label className="field"><span>Text für</span>
        <select value={form.audience} onChange={set('audience')}>
          {Object.entries(AUDIENCE).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
        </select></label>
      <label className="check span-2">
        <input type="checkbox" checked={form.notify_resolved} onChange={set('notify_resolved')} />
        Auch Entwarnung senden, wenn ein gemeldeter Treffer erledigt ist
      </label>
      {kind.channel === 'webhook' && (
        <p className="muted small span-2">Webhook-URLs enthalten einen geheimen Schlüssel und werden nach dem Speichern nur gekürzt angezeigt.</p>
      )}
      <div className="row span-2">
        <button className="btn btn-primary">{editing ? 'Speichern' : 'Empfänger anlegen'}</button>
        <button type="button" className="btn btn-ghost" onClick={onCancel}>Abbrechen</button>
      </div>
    </form>
  )
}

// ---------------------------------------------------------------- Seite

export default function Notifications() {
  const { data: recipients, error, loading, reload } = useApi('/api/recipients')
  const [editing, setEditing] = useState(null)
  const [actionError, setActionError] = useState(null)
  const [tests, setTests] = useState({})   // Ergebnis der Testnachricht je Empfaenger

  async function sendTest(r) {
    setTests((t) => ({ ...t, [r.id]: { busy: true } }))
    try {
      const res = await api(`/api/recipients/${r.id}/test`, { method: 'POST' })
      setTests((t) => ({ ...t, [r.id]: { ok: true, text: res.detail } }))
    } catch (err) {
      setTests((t) => ({ ...t, [r.id]: { ok: false, text: err.message } }))
    }
  }

  async function patch(r, body) {
    setActionError(null)
    try {
      await api(`/api/recipients/${r.id}`, { method: 'PATCH', body })
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  if (loading && !recipients) return <Loading />
  return (
    <>
      <header className="page-header page-header-actions">
        <div>
          <h1>Benachrichtigungen</h1>
          <p className="muted">
            Wer bei neuen Treffern informiert wird. Jeder Treffer wird je Empfänger nur einmal gemeldet,
            erneut nur, wenn das Risiko steigt. Der Versand selbst folgt im nächsten Schritt.
          </p>
        </div>
        {!editing && <button className="btn btn-primary" onClick={() => setEditing(EMPTY)}>Empfänger hinzufügen</button>}
      </header>
      <ErrorBox error={error || actionError} />

      {editing && (
        <Card title={editing.id ? `Empfänger bearbeiten: ${editing.name}` : 'Neuer Empfänger'}>
          <RecipientForm initial={editing} onCancel={() => setEditing(null)} onSaved={() => { setEditing(null); reload() }} />
        </Card>
      )}

      {recipients && <Overview recipients={recipients} />}

      {recipients && (
        <Card title="Empfänger">
          {recipients.length === 0 ? <Empty>Noch keine Empfänger angelegt.</Empty> : (
            <table className="table">
              <thead>
                <tr><th>Empfänger</th><th>Benachrichtigen</th><th>Wann</th><th>Entwarnung</th><th>Text für</th><th /></tr>
              </thead>
              <tbody>
                {recipients.map((r) => (
                  <tr key={r.id} className={r.is_active ? '' : 'row-resolved'}>
                    <td>
                      <strong>{r.name}</strong>{!r.is_active && <span className="muted small"> (deaktiviert)</span>}
                      <div className="muted small">{KINDS[kindOf(r)].label}: {r.address}</div>
                      {tests[r.id] && !tests[r.id].busy && (
                        <div className={`small ${tests[r.id].ok ? 'tone-good' : 'tone-bad'}`} role="status">
                          {tests[r.id].ok ? '✓ ' : '✗ '}{tests[r.id].text}
                        </div>
                      )}
                    </td>
                    <td>
                      <select value={r.min_risk_level} aria-label="Benachrichtigen ab"
                              onChange={(e) => patch(r, { min_risk_level: e.target.value })}>
                        {RISK_LEVELS.map((l) => <option key={l} value={l}>{MIN_LEVEL_TEXT[l]}</option>)}
                      </select>
                    </td>
                    <td>
                      <select value={r.timing} aria-label="Wann" onChange={(e) => patch(r, { timing: e.target.value })}>
                        {Object.entries(TIMING).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
                      </select>
                    </td>
                    <td>
                      <input type="checkbox" checked={r.notify_resolved} aria-label="Entwarnung senden"
                             onChange={(e) => patch(r, { notify_resolved: e.target.checked })} />
                    </td>
                    <td>{label(AUDIENCE, r.audience)}</td>
                    <td className="actions">
                      <button className="btn btn-small" onClick={() => sendTest(r)} disabled={tests[r.id]?.busy}
                              title="Schickt eine kurze Testnachricht an diesen Empfänger">
                        {tests[r.id]?.busy ? 'Sende …' : 'Test senden'}
                      </button>
                      <button className="btn btn-small" onClick={() => setEditing(r)}>Bearbeiten</button>
                      <button className="btn btn-small" onClick={() => patch(r, { is_active: !r.is_active })}>
                        {r.is_active ? 'Deaktivieren' : 'Aktivieren'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="muted small spacer">
            „Text für“ bestimmt, welche Fassung der Empfehlung der Empfänger bekommt: technisch für die IT-Sicherheit,
            knapp für das Management oder sehr kurz für die Geschäftsführung.
          </p>
        </Card>
      )}
    </>
  )
}
