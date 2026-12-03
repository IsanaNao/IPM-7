import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'
import { STATUS, formatDate } from '../labels.js'
import { ErrorBox, StatusBadge } from './ui.jsx'

// Bearbeitungsstatus anzeigen und (ab Rolle Analyst) aendern.
export default function StatusEditor({ path, current, onSaved }) {
  const { can } = useAuth()
  const [status, setStatus] = useState(current.status)
  const [note, setNote] = useState(current.note || '')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => { setStatus(current.status); setNote(current.note || '') }, [current.status, current.note])

  const changedBy = current.updated_by && (
    <p className="muted small">Zuletzt geändert von {current.updated_by}, {formatDate(current.updated_at)}</p>
  )

  if (!can('analyst')) {
    return (
      <div>
        <StatusBadge status={current.status} />
        {current.note && <p>{current.note}</p>}
        {changedBy}
      </div>
    )
  }

  async function save(event) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const saved = await api(path, { method: 'PUT', body: { status, note: note.trim() || null } })
      onSaved?.(saved)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  const dirty = status !== current.status || (note.trim() || null) !== (current.note || null)
  return (
    <form onSubmit={save} className="status-editor">
      <ErrorBox error={error} />
      <div className="segmented" role="radiogroup" aria-label="Status">
        {Object.entries(STATUS).map(([key, text]) => (
          <button type="button" key={key} role="radio" aria-checked={status === key}
                  className={status === key ? 'active' : ''} onClick={() => setStatus(key)}>{text}</button>
        ))}
      </div>
      <textarea rows={2} placeholder="Notiz, z. B. Ticketnummer oder Begründung" value={note}
                maxLength={2000} onChange={(e) => setNote(e.target.value)} />
      <div className="row">
        <button className="btn btn-primary" disabled={busy || !dirty}>{busy ? 'Speichern …' : 'Speichern'}</button>
        {changedBy}
      </div>
    </form>
  )
}
