import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { useAuth } from '../auth.jsx'
import { Card, Empty, ErrorBox, Loading, RiskBadge, useApi } from '../components/ui.jsx'
import { formatDate } from '../labels.js'

const ASSET_TYPE = {
  server: 'Server', firewall: 'Firewall', vpn_gateway: 'VPN-Gateway', client: 'Client', mail_server: 'Mailserver',
  database: 'Datenbank', web_application: 'Webanwendung', container_host: 'Container-Host',
  network_device: 'Netzwerkgerät', other: 'Sonstiges',
}

// Zaehler aus den Antworten von M3 (Inventar- und SBOM-Import)
const RESULT_LABELS = {
  assets_created: 'Systeme neu', assets_updated: 'Systeme geändert', assets_deactivated: 'Systeme deaktiviert',
  components_created: 'Software neu', components_updated: 'Software geändert', components_deactivated: 'Software deaktiviert',
  packages: 'Pakete in der SBOM', packages_matchable: 'davon abgleichbar', os_packages_not_matched: 'Betriebssystempakete (nicht abgeglichen)',
}

function ImportResult({ result }) {
  if (!result) return null
  const counts = Object.entries(RESULT_LABELS).filter(([key]) => result[key] !== undefined)
  return (
    <div className="alert alert-ok">
      {result.unchanged ? 'Diese SBOM wurde schon importiert, es hat sich nichts geändert.' : 'Import abgeschlossen.'}
      <div className="result-grid">
        {counts.map(([key, text]) => <span key={key}><strong>{result[key]}</strong> {text}</span>)}
      </div>
      {result.warnings?.length > 0 && (
        <>
          <div className="small"><strong>Hinweise zur Schreibweise</strong> (Software wird sonst evtl. nicht erkannt):</div>
          <ul className="small">{result.warnings.map((w, i) => <li key={i}>{w.asset_key && `${w.asset_key}: `}{w.message}</li>)}</ul>
        </>
      )}
    </div>
  )
}

function UploadForm({ title, accept, hint, path, params, children, onDone }) {
  const input = useRef(null)
  const [file, setFile] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)

  async function submit(event) {
    event.preventDefault()
    if (!file) return
    setBusy(true)
    setError(null)
    setResult(null)
    const form = new FormData()
    form.append('file', file)
    try {
      setResult(await api(path, { method: 'POST', body: form, params }))
      setFile(null)
      input.current.value = ''
      onDone()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="upload">
      <h3>{title}</h3>
      <p className="muted small">{hint}</p>
      <div className="form-inline">
        {children}
        <input ref={input} type="file" accept={accept} onChange={(e) => setFile(e.target.files[0] || null)} />
        <button className="btn btn-primary" disabled={!file || busy}>{busy ? 'Wird importiert …' : 'Importieren'}</button>
      </div>
      <ErrorBox error={error} />
      <ImportResult result={result} />
    </form>
  )
}

// Schreibweise von Hersteller und Produkt wie in den NVD-CPEs, damit M3 die Software beim Abgleich erkennt
function CpeSearch() {
  const [query, setQuery] = useState('')
  const [state, setState] = useState({ data: null, error: null, loading: false })
  const [copied, setCopied] = useState(null)

  useEffect(() => {
    const q = query.trim()
    if (q.length < 2) {
      setState({ data: null, error: null, loading: false })
      return undefined
    }
    let cancelled = false
    setState((s) => ({ ...s, loading: true }))
    const timer = setTimeout(() => {
      api('/api/cpe/suggest', { params: { q } })
        .then((data) => !cancelled && setState({ data, error: null, loading: false }))
        .catch((error) => !cancelled && setState({ data: null, error, loading: false }))
    }, 250)
    return () => { cancelled = true; clearTimeout(timer) }
  }, [query])

  async function copy(text) {
    await navigator.clipboard.writeText(text)
    setCopied(text)
    setTimeout(() => setCopied(null), 1500)
  }

  const { data, error, loading } = state
  return (
    <div className="upload">
      <h3>Schreibweise nachschlagen (CPE-Wörterbuch)</h3>
      <p className="muted small">
        Argos erkennt Software nur, wenn Hersteller und Produkt so geschrieben sind wie in den NVD-Daten,
        z. B. <code>fortinet</code> / <code>fortios</code> statt „FortiGate“. Am genauesten ist die Spalte <code>cpe23</code>.
      </p>
      <div className="cpe-search">
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Hersteller oder Produkt"
               placeholder="Hersteller oder Produkt, z. B. fortios oder „microsoft exchange“" />
        {loading && <span className="muted small">Suche …</span>}
      </div>
      <ErrorBox error={error} />
      {data && !data.ready && (
        <div className="alert alert-warn">Das Wörterbuch wird gerade aus den NVD-Daten aufgebaut. Bitte in einer Minute erneut suchen.</div>
      )}
      {data?.ready && (data.items.length === 0 ? <Empty>Nichts gefunden. Ohne Treffer hier findet auch der Abgleich nichts.</Empty> : (
        <table className="table">
          <thead><tr><th>Hersteller (vendor)</th><th>Produkt (product)</th><th className="num">CVEs</th><th>cpe23-Vorlage</th><th /></tr></thead>
          <tbody>
            {data.items.map((item) => (
              <tr key={`${item.vendor}:${item.product}`}>
                <td><code>{item.vendor}</code></td>
                <td><code>{item.product}</code></td>
                <td className="num">{item.cve_count}</td>
                <td className="mono">{item.cpe23}</td>
                <td className="actions">
                  <button className="btn btn-small" onClick={() => copy(item.cpe23)}>{copied === item.cpe23 ? 'Kopiert' : 'Kopieren'}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
      {data?.ready && data.refreshed_at && <p className="muted small">Stand des Wörterbuchs: {formatDate(data.refreshed_at)}</p>}
    </div>
  )
}

function Suppressions() {
  const { data, error, loading, reload } = useApi('/api/suppressions')
  const [actionError, setActionError] = useState(null)

  async function lift(s) {
    if (!window.confirm(`Markierung für ${s.match_key} auf ${s.asset_key} aufheben? Der nächste Lauf gleicht wieder ab.`)) return
    setActionError(null)
    try {
      await api(`/api/suppressions/${s.id}`, { method: 'DELETE' })
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  return (
    <Card title="Als Fehlalarm markiert">
      <ErrorBox error={error || actionError} />
      {loading && !data && <Loading />}
      {data && (data.length === 0 ? <Empty>Keine Markierungen.</Empty> : (
        <table className="table">
          <thead><tr><th>Schwachstelle</th><th>System / Software</th><th>Begründung</th><th>Von</th><th /></tr></thead>
          <tbody>
            {data.map((s) => (
              <tr key={s.id}>
                <td>{s.match_key}</td>
                <td>{s.asset_key}<div className="muted small">{s.component_name}</div></td>
                <td>{s.reason}</td>
                <td>{s.created_by}<div className="muted small">{formatDate(s.created_at)}</div></td>
                <td className="actions"><button className="btn btn-small" onClick={() => lift(s)}>Aufheben</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
    </Card>
  )
}

export default function Assets() {
  const { can } = useAuth()
  const { data, error, loading, reload } = useApi('/api/assets')
  const [sbomAsset, setSbomAsset] = useState('')
  const [imageRef, setImageRef] = useState('')
  if (loading && !data) return <Loading />
  const activeAssets = (data || []).filter((a) => a.is_active)

  return (
    <>
      <header className="page-header">
        <h1>Inventar</h1>
        <p className="muted">Systeme des Unternehmens, mit denen jede Meldung abgeglichen wird. Die Daten verlassen das System nie.</p>
      </header>
      <ErrorBox error={error} />

      {can('admin') && (
        <Card title="Inventar aktualisieren">
          <UploadForm title="Inventar als CSV" accept=".csv,text/csv" path="/api/inventory/assets" onDone={reload}
                      hint={<>Eine Zeile je Software auf einem System. Die Datei ist ein vollständiger Stand: Systeme und Software,
                        die fehlen, werden deaktiviert. Spalten und Beispiel: <code>m3_risk/README.md</code>, Abschnitt 6.</>} />
          <UploadForm title="SBOM eines Container-Images" accept=".json,application/json" path="/api/inventory/sbom"
                      params={{ asset_key: sbomAsset, image_ref: imageRef }} onDone={reload}
                      hint={<>CycloneDX-JSON, z. B. erzeugt mit <code>syft &lt;image&gt; -o cyclonedx-json</code>. So erkennt Argos auch
                        Lücken in Bibliotheken, die im Image stecken.</>}>
            {/* Eine SBOM gehoert immer zu einem bestehenden System aus dem CSV-Import */}
            <select value={sbomAsset} onChange={(e) => setSbomAsset(e.target.value)} required aria-label="System"
                    disabled={activeAssets.length === 0}>
              <option value="">{activeAssets.length === 0 ? 'Zuerst Inventar als CSV importieren' : 'System wählen …'}</option>
              {activeAssets.map((a) => <option key={a.asset_id} value={a.asset_key}>{a.name} ({a.asset_key})</option>)}
            </select>
            <input placeholder="Image, z. B. n8nio/n8n:1.70.0 (optional)" value={imageRef} onChange={(e) => setImageRef(e.target.value)} />
          </UploadForm>
          <CpeSearch />
        </Card>
      )}

      {data && (data.length === 0 ? (
        <Empty>Noch kein Inventar importiert.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>System</th><th>Typ</th><th>Kritikalität</th><th>Internet</th><th>Software</th><th>Offene Treffer</th><th>Höchstes Risiko</th></tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.asset_id} className={a.is_active ? '' : 'row-resolved'}>
                  <td>
                    {a.name}
                    <div className="muted small">{a.asset_key}{a.owner_team && ` · ${a.owner_team}`}{!a.is_active && ' · deaktiviert'}</div>
                  </td>
                  <td>{ASSET_TYPE[a.asset_type] || a.asset_type}<div className="muted small">{a.environment}</div></td>
                  <td><span className={`crit crit-${a.criticality}`}>{a.criticality}</span> / 5</td>
                  <td>{a.internet_exposed ? 'erreichbar' : 'intern'}</td>
                  <td>
                    {a.active_component_count}
                    {a.top_level_components?.length > 0 && (
                      <div className="muted small clamp">
                        {a.top_level_components.filter((c) => c.is_active).slice(0, 3).map((c) => `${c.name} ${c.version || ''}`).join(', ')}
                      </div>
                    )}
                  </td>
                  <td>{a.open_finding_count > 0 ? <Link to={`/findings?q=${encodeURIComponent(a.asset_key)}`}>{a.open_finding_count}</Link> : 0}</td>
                  <td>{a.highest_risk_level ? <RiskBadge level={a.highest_risk_level} /> : <span className="muted">–</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}

      {can('analyst') && <div className="spacer"><Suppressions /></div>}
    </>
  )
}
