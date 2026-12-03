import { useState } from 'react'
import { useAuth } from '../auth.jsx'
import { Card, ErrorBox } from '../components/ui.jsx'
import { ROLE, label } from '../labels.js'

export default function Account() {
  const { user, changePassword } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState(null)
  const [done, setDone] = useState(false)

  async function submit(event) {
    event.preventDefault()
    setError(null)
    setDone(false)
    if (next !== repeat) {
      setError(new Error('Die beiden neuen Passwörter stimmen nicht überein.'))
      return
    }
    try {
      await changePassword(current, next)
      setDone(true)
      setCurrent('')
      setNext('')
      setRepeat('')
    } catch (err) {
      setError(err)
    }
  }

  return (
    <>
      <header className="page-header">
        <h1>Mein Konto</h1>
        <p className="muted">{user.username} · {label(ROLE, user.role)}</p>
      </header>
      <Card title="Passwort ändern">
        <form onSubmit={submit} className="form-narrow">
          <ErrorBox error={error} />
          {done && <div className="alert alert-ok">Passwort geändert. Andere Sitzungen wurden abgemeldet.</div>}
          <label className="field"><span>Aktuelles Passwort</span>
            <input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required /></label>
          <label className="field"><span>Neues Passwort (mindestens 10 Zeichen)</span>
            <input type="password" autoComplete="new-password" minLength={10} value={next} onChange={(e) => setNext(e.target.value)} required /></label>
          <label className="field"><span>Neues Passwort wiederholen</span>
            <input type="password" autoComplete="new-password" minLength={10} value={repeat} onChange={(e) => setRepeat(e.target.value)} required /></label>
          <button className="btn btn-primary">Passwort ändern</button>
        </form>
      </Card>
    </>
  )
}
