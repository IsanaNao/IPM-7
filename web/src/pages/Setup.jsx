import { useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth.jsx'
import ThemeToggle from '../components/ThemeToggle.jsx'
import { ErrorBox, Loading } from '../components/ui.jsx'
import Logo from '../components/Logo.jsx'

// Erste Anmeldung mit Startpasswort. Der automatisch angelegte Admin waehlt zusaetzlich einen eigenen Namen.
export default function Setup() {
  const { user, loading, needsSetup, completeSetup, logout } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  if (loading) return <Loading />
  if (!user) return <Navigate to="/login" replace />
  if (!needsSetup) return <Navigate to="/" replace />
  const askName = user.must_change_username

  async function submit(event) {
    event.preventDefault()
    setError(null)
    if (password !== repeat) {
      setError(new Error('Die beiden Passwörter stimmen nicht überein.'))
      return
    }
    setBusy(true)
    try {
      await completeSetup(askName ? username.trim() : null, password)
      navigate('/', { replace: true })
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-page">
      <div className="corner"><ThemeToggle /></div>
      <form className="login-card" onSubmit={submit}>
        <div className="brand brand-large">
          <Logo size={40} />
          Argos AI
        </div>
        <h2 className="setup-title">Konto einrichten</h2>
        <p className="muted small">
          {askName
            ? 'Sie haben sich mit dem automatisch erzeugten Startzugang angemeldet. Bitte wählen Sie einen eigenen Benutzernamen und ein eigenes Passwort.'
            : `Hallo ${user.username}, Ihr Passwort wurde von einer Administratorin oder einem Administrator vergeben. Bitte wählen Sie ein eigenes Passwort.`}
        </p>
        <ErrorBox error={error} />
        {askName && (
          <label className="field">
            <span>Neuer Benutzername</span>
            <input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required
                   pattern="[A-Za-z0-9._\-]{3,64}" title="3 bis 64 Zeichen: Buchstaben, Ziffern, Punkt, Unterstrich, Bindestrich" />
          </label>
        )}
        <label className="field">
          <span>Neues Passwort (mindestens 10 Zeichen)</span>
          <input autoFocus={!askName} type="password" autoComplete="new-password" minLength={10} value={password}
                 onChange={(e) => setPassword(e.target.value)} required />
        </label>
        <label className="field">
          <span>Neues Passwort wiederholen</span>
          <input type="password" autoComplete="new-password" minLength={10} value={repeat}
                 onChange={(e) => setRepeat(e.target.value)} required />
        </label>
        <button className="btn btn-primary btn-block" disabled={busy}>{busy ? 'Speichern …' : 'Speichern und weiter'}</button>
        <button type="button" className="btn btn-ghost btn-block" onClick={logout}>Abmelden</button>
      </form>
    </div>
  )
}
