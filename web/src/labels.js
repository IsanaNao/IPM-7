// Deutsche Bezeichnungen fuer die Codes aus M2, M3 und M4.

export const RISK_LEVELS = ['critical', 'high', 'medium', 'low', 'info']

export const RISK = {
  critical: 'Kritisch',
  high: 'Hoch',
  medium: 'Mittel',
  low: 'Niedrig',
  info: 'Info',
}

export const CATEGORY = {
  VULNERABILITY: 'Schwachstelle',
  ATTACK: 'Angriff',
  OUTAGE: 'Störung',
  REGULATION: 'Regulatorik',
  GEOPOLITICS: 'Geopolitik',
  OTHER: 'Sonstiges',
}

export const TRUST = {
  CONFIRMED: 'Bestätigt',
  UNCONFIRMED: 'Unbestätigt',
  CONTRADICTORY: 'Widersprüchlich',
}

export const STATUS = {
  new: 'Neu',
  in_progress: 'In Bearbeitung',
  done: 'Erledigt',
  irrelevant: 'Nicht relevant',
}

export const ACTION = {
  patch_immediately: 'Sofort patchen',
  patch_urgently: 'Dringend patchen',
  patch_scheduled: 'Patch einplanen',
  patch_next_cycle: 'Im nächsten Wartungszyklus patchen',
  monitor: 'Beobachten',
  review_vendor_dependency: 'Herstellerabhängigkeit prüfen',
}

export const MATCH_METHOD = {
  cpe_version: 'Produkt und Version (CPE)',
  purl_version: 'Paket und Version (SBOM)',
  cpe_product_only: 'Nur Produkt, Version unklar',
  name_only: 'Nur Produktname',
  vendor_exposure: 'Herstellerbezug',
}

export const VERSION_STATUS = {
  affected: 'Version betroffen',
  unknown: 'Version unklar',
  not_applicable: 'Keine Versionsprüfung',
}

export const RELATION = {
  CONFIRMATION: 'Bestätigung',
  ADDITION: 'Ergänzung',
  CONTRADICTION: 'Widerspruch',
}

// Kernaussagen, die M2 zwischen Quellen vergleicht
export const CLAIM_TYPE = {
  affected_versions: 'betroffene Versionen',
  active_exploitation: 'aktive Ausnutzung',
  patch_available: 'Patch verfügbar',
}

// Woher das Datum "erstmals bekannt" stammt (m4.report_dates)
export const DATE_SOURCE = {
  report: 'Veröffentlichung dieser Meldung',
  cve: 'Veröffentlichung der CVE (NVD)',
  kev: 'Aufnahme in CISA KEV (aktiv ausgenutzt)',
  cluster: 'frühere Meldung zum selben Sachverhalt',
  event: 'Beginn des Ereignisses laut KI-Analyse',
}

export const SOURCE_TYPE = {
  authority: 'Behörde',
  vendor: 'Hersteller',
  press: 'Fachpresse',
  social: 'Soziale Medien',
}

export const CONNECTOR = {
  rss: 'RSS-Feed',
  cisa_kev: 'CISA KEV',
  nvd: 'NVD',
  epss: 'EPSS',
  osv: 'OSV',
}

export const SOURCE_STATUS = {
  active: 'Aktiv',
  disabled: 'Deaktiviert',
  blocked: 'Gesperrt',
}

export const ROLE = {
  admin: 'Administrator',
  analyst: 'Analyst',
  viewer: 'Betrachter',
}

export const AUDIENCE = {
  it_security: 'IT-Sicherheit',
  management: 'Management',
  executive: 'Geschäftsführung',
}

export const FACTOR = {
  severity: 'Schwere (CVSS)',
  exploitation: 'Ausnutzung (KEV/EPSS)',
  criticality: 'Kritikalität des Systems',
  exposure: 'Internet-Erreichbarkeit',
  trust: 'Glaubwürdigkeit',
  confidence: 'Treffersicherheit',
}

export function label(map, key) {
  return map[key] || key || '–'
}

const dateFormat = new Intl.DateTimeFormat('de-DE', { dateStyle: 'medium', timeStyle: 'short' })
const dayFormat = new Intl.DateTimeFormat('de-DE', { dateStyle: 'medium' })

export function formatDate(value, withTime = true) {
  if (!value) return '–'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : (withTime ? dateFormat : dayFormat).format(date)
}

export function formatPercent(value) {
  return value === null || value === undefined ? '–' : `${Math.round(Number(value) * 100)} %`
}

// "in 3 Tagen" / "seit 2 Tagen überfällig"
export function deadlineText(value) {
  if (!value) return 'keine Frist'
  const hours = (new Date(value).getTime() - Date.now()) / 36e5
  const abs = Math.abs(hours)
  const amount = abs < 48 ? `${Math.max(1, Math.round(abs))} Std.` : `${Math.round(abs / 24)} Tagen`
  return hours < 0 ? `seit ${amount} überfällig` : `in ${amount}`
}
