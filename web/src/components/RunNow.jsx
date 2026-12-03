import { useState } from 'react'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'

// Startet in n8n sofort einen Durchlauf (Quellen abrufen, uebersetzen, analysieren, abgleichen).
export default function RunNow({ onStarted }) {
  const { can } = useAuth()
  const [state, setState] = useState({ busy: false, message: null, error: false })
  if (!can('analyst')) return null

  async function start() {
    setState({ busy: true, message: null, error: false })
    try {
      await api('/api/run-now', { method: 'POST' })
      setState({ busy: false, error: false,
                 message: 'Lauf gestartet. Neue Meldungen erscheinen nach und nach, je nach Menge dauert das einige Minuten.' })
      onStarted?.()
    } catch (err) {
      setState({ busy: false, message: err.message, error: true })
    }
  }

  return (
    <div className="run-now">
      <button className="btn btn-primary" onClick={start} disabled={state.busy}>
        {state.busy ? 'Wird gestartet …' : 'Jetzt ausführen'}
      </button>
      {state.message && <span className={`small ${state.error ? 'tone-bad' : 'muted'}`} role="status">{state.message}</span>}
    </div>
  )
}
