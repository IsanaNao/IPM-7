// Zugriff auf die M4-API. Das Token liegt nur im sessionStorage (gilt fuer diesen Tab, weg beim Schliessen).

const TOKEN_KEY = 'argos.token'

export function getToken() {
  try {
    return sessionStorage.getItem(TOKEN_KEY)
  } catch {
    return null
  }
}

export function setToken(token) {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token)
    else sessionStorage.removeItem(TOKEN_KEY)
  } catch {
    /* Speicher gesperrt (privater Modus): Anmeldung gilt dann nur bis zum Neuladen */
  }
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

// Wird von auth.jsx gesetzt: bei 401 abmelden und zur Anmeldung
let onUnauthorized = () => {}
export function setUnauthorizedHandler(handler) {
  onUnauthorized = handler
}

function detailText(detail) {
  if (!detail) return null
  if (typeof detail === 'string') return detail
  // FastAPI-Validierungsfehler: Liste mit {loc, msg}
  if (Array.isArray(detail)) return detail.map((d) => `${(d.loc || []).slice(1).join('.')}: ${d.msg}`).join('; ')
  return JSON.stringify(detail)
}

export async function api(path, { method = 'GET', body, params } = {}) {
  const url = new URL(path, window.location.origin)
  for (const [key, value] of Object.entries(params || {})) {
    if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, value)
  }
  const headers = { Accept: 'application/json' }
  const token = getToken()
  if (token) headers.Authorization = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  let response
  try {
    response = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
  } catch {
    throw new ApiError(0, 'Server nicht erreichbar')
  }
  if (response.status === 204) return null
  const data = await response.json().catch(() => null)
  if (!response.ok) {
    if (response.status === 401 && token) onUnauthorized()
    throw new ApiError(response.status, detailText(data?.detail) || `Fehler ${response.status}`)
  }
  return data
}
