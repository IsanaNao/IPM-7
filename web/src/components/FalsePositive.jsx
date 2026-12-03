import { useEffect, useState } from 'react'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'
import { ErrorBox } from './ui.jsx'

// Treffer als Fehlalarm markieren (M3 schliesst ihn und ueberspringt ihn kuenftig) oder die Markierung aufheben.
export default function FalsePositive({ finding, onChanged }) {
  const { can } = useAuth()
  const [reason, setReason] = useState('')
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [suppression, setSuppression] = useState(null)
  const suppressed = finding.status === 'resolved' && finding.resolved_reason === 'suppressed'

  useEffect(() => {
    if (!suppressed || !can('analyst')) return
    api('/api/suppressions')
      .then((list) => setSuppression(list.find((s) => s.component_id === finding.component_id && s.match_key === finding.match_key) || null))
      .catch(setError)
  }, [suppressed, finding.component_id, finding.match_key, can])

  if (!can('analyst')) return null

  async function run(action) {
    setBusy(true)
    setError(null)
    try {
      await action()
      setOpen(false)
      setReason('')
      onChanged()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  if (suppressed) {
    return (
      <div className="false-positive">
        <ErrorBox error={error} />
        {suppression && (
          <>
            <p className="small">Als Fehlalarm markiert von {suppression.created_by}: „{suppression.reason}“</p>
            <button className="btn btn-small" disabled={busy}
                    onClick={() => run(() => api(`/api/suppressions/${suppression.id}`, { method: 'DELETE' }))}>
              Markierung aufheben
            </button>
            <p className="muted small">Der Treffer wird beim nächsten Lauf neu geprüft.</p>
          </>
        )}
      </div>
    )
  }
  if (finding.status !== 'open') return null

  return (
    <div className="false-positive">
      <ErrorBox error={error} />
      {!open ? (
        <button className="btn btn-small" onClick={() => setOpen(true)}>Als Fehlalarm markieren …</button>
      ) : (
        <form onSubmit={(e) => { e.preventDefault(); run(() => api('/api/suppressions', { method: 'POST', body: { match_id: finding.match_id, reason } })) }}>
          <p className="small">
            Der Treffer wird geschlossen und bei künftigen Läufen für diese Software und {finding.match_key} übersprungen.
          </p>
          <textarea rows={2} required minLength={3} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)}
                    placeholder="Begründung, z. B. betroffene Funktion ist deaktiviert" />
          <div className="row">
            <button className="btn btn-danger" disabled={busy || reason.trim().length < 3}>Als Fehlalarm markieren</button>
            <button type="button" className="btn btn-ghost" onClick={() => setOpen(false)}>Abbrechen</button>
          </div>
        </form>
      )}
    </div>
  )
}
