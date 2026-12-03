import { useEffect, useState } from 'react'

// Hell/Dunkel. Gespeichert wird nur eine ausdrueckliche Wahl; ohne Wahl gilt die Systemeinstellung.
// index.html setzt data-theme schon vor dem ersten Zeichnen, damit die Seite nicht kurz hell aufblitzt.
const KEY = 'argos.theme'
const systemDark = () => window.matchMedia?.('(prefers-color-scheme: dark)').matches

function stored() {
  try {
    return localStorage.getItem(KEY)
  } catch {
    return null
  }
}

export default function ThemeToggle() {
  const [theme, setTheme] = useState(() => stored() || (systemDark() ? 'dark' : 'light'))

  useEffect(() => {
    document.documentElement.dataset.theme = theme
  }, [theme])

  function toggle() {
    const next = theme === 'dark' ? 'light' : 'dark'
    try {
      localStorage.setItem(KEY, next)
    } catch {
      /* gesperrter Speicher: Wahl gilt bis zum Neuladen */
    }
    setTheme(next)
  }

  const dark = theme === 'dark'
  const text = dark ? 'Hellen Modus einschalten' : 'Dunklen Modus einschalten'
  return (
    <button type="button" className="theme-toggle" onClick={toggle} aria-label={text} title={text}>
      {dark ? (
        // Sonne
        <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
          <circle cx="12" cy="12" r="4.5" />
          <path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8" />
        </svg>
      ) : (
        // Mond
        <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round">
          <path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11z" />
        </svg>
      )}
    </button>
  )
}
