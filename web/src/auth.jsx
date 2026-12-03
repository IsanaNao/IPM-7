import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { api, getToken, setToken, setUnauthorizedHandler } from './api.js'

const AuthContext = createContext(null)

const ROLE_RANK = { viewer: 1, analyst: 2, admin: 3 }

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(Boolean(getToken()))

  const logoutLocal = useCallback(() => {
    setToken(null)
    setUser(null)
  }, [])

  useEffect(() => {
    setUnauthorizedHandler(logoutLocal)
    if (!getToken()) return
    api('/api/auth/me')
      .then(setUser)
      .catch(logoutLocal)
      .finally(() => setLoading(false))
  }, [logoutLocal])

  const login = useCallback(async (username, password) => {
    const result = await api('/api/auth/login', { method: 'POST', body: { username, password } })
    setToken(result.access_token)
    setUser(result.user)
  }, [])

  const logout = useCallback(async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' })
    } finally {
      logoutLocal()
    }
  }, [logoutLocal])

  const changePassword = useCallback(async (currentPassword, newPassword) => {
    const result = await api('/api/auth/password', {
      method: 'POST',
      body: { current_password: currentPassword, new_password: newPassword },
    })
    setToken(result.access_token)
    setUser(result.user)
  }, [])

  // Erste Anmeldung mit Startpasswort: eigenes Passwort und ggf. eigener Benutzername
  const completeSetup = useCallback(async (username, newPassword) => {
    const result = await api('/api/auth/setup', { method: 'POST', body: { username: username || null, new_password: newPassword } })
    setToken(result.access_token)
    setUser(result.user)
  }, [])

  const value = useMemo(
    () => ({
      user,
      loading,
      login,
      logout,
      changePassword,
      completeSetup,
      // Solange ein Startpasswort gilt, sperrt M4 alles ausser der Einrichtung
      needsSetup: Boolean(user && (user.must_change_password || user.must_change_username)),
      can: (role) => Boolean(user) && ROLE_RANK[user.role] >= ROLE_RANK[role],
    }),
    [user, loading, login, logout, changePassword, completeSetup],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  return useContext(AuthContext)
}
