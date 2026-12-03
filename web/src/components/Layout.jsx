import { NavLink, Outlet } from 'react-router-dom'
import { useAuth } from '../auth.jsx'
import { ROLE, label } from '../labels.js'

const NAV = [
  { to: '/', label: 'Übersicht', end: true },
  { to: '/reports', label: 'Meldungen' },
  { to: '/findings', label: 'Betroffene Systeme' },
  { to: '/assets', label: 'Inventar' },
  { to: '/sources', label: 'Quellen' },
  { to: '/users', label: 'Benutzer', role: 'admin' },
]

export default function Layout() {
  const { user, logout, can } = useAuth()
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true" />
          Argos AI
        </div>
        <nav>
          {NAV.filter((item) => !item.role || can(item.role)).map((item) => (
            <NavLink key={item.to} to={item.to} end={item.end} className="nav-link">
              {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-footer">
          <NavLink to="/account" className="nav-link">
            <span className="user-name">{user.username}</span>
            <span className="user-role">{label(ROLE, user.role)}</span>
          </NavLink>
          <button className="btn btn-ghost" onClick={logout}>Abmelden</button>
        </div>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  )
}
