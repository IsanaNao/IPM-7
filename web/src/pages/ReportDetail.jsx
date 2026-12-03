import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import StatusEditor from '../components/StatusEditor.jsx'
import { Card, CategoryBadge, Empty, ErrorBox, Loading, RiskBadge, TrustBadge, useApi } from '../components/ui.jsx'
import {
  ACTION, CLAIM_TYPE, DATE_SOURCE, RELATION, SOURCE_TYPE, deadlineText, formatDate, formatPercent, label,
} from '../labels.js'

const TRUST_PARTS = [
  ['source_type_score', 'Art der Quelle'],
  ['corroboration_score', 'Bestätigung durch andere Quellen'],
  ['primary_source_score', 'Primärquelle'],
  ['recency_score', 'Aktualität'],
  ['contradiction_score', 'Keine Widersprüche'],
]

// M2 speichert Kernaussagen als {claim_type, value, evidence}; value ist ja/nein/unbekannt oder Versionsangabe.
function Claim({ claim }) {
  if (typeof claim === 'string') return <li>{claim}</li>
  const { claim_type: type, value, evidence } = claim || {}
  let text = value
  if (value === true) text = 'ja'
  else if (value === false) text = 'nein'
  else if (value === null || value === undefined) text = 'unbekannt'
  else if (Array.isArray(value)) text = value.join(', ')
  else if (typeof value === 'object') text = JSON.stringify(value)
  return (
    <li>
      <strong>{label(CLAIM_TYPE, type)}:</strong> {text}
      {evidence && <div className="muted small">„{evidence}“</div>}
    </li>
  )
}

export function Meter({ value }) {
  const pct = Math.max(0, Math.min(100, Math.round(Number(value || 0) * 100)))
  return <span className="meter" role="img" aria-label={`${pct} %`}><span style={{ width: `${pct}%` }} /></span>
}

function Findings({ findings }) {
  if (findings.length === 0) {
    return <Empty>Kein System im Inventar ist von dieser Meldung betroffen.</Empty>
  }
  return (
    <table className="table">
      <thead><tr><th>Risiko</th><th>System</th><th>Betroffene Software</th><th>Maßnahme</th><th>Frist</th></tr></thead>
      <tbody>
        {findings.map((f) => (
          <tr key={f.match_id} className={f.status === 'resolved' ? 'row-resolved' : ''}>
            <td>
              <Link to={`/findings/${f.match_id}`}><RiskBadge level={f.risk_level} /></Link>
              {f.risk_score !== null && <span className="muted small"> {Math.round(f.risk_score)}</span>}
              {f.status === 'resolved' && <div className="muted small">erledigt</div>}
            </td>
            <td>
              <Link to={`/findings/${f.match_id}`}>{f.asset_name}</Link>
              <div className="muted small">Kritikalität {f.criticality}/5{f.internet_exposed && ' · aus dem Internet erreichbar'}</div>
            </td>
            <td>
              {f.component_name} {f.component_version}
              {!f.is_direct && f.dependency_path_names && (
                <div className="muted small">über {f.dependency_path_names.join(' → ')}</div>
              )}
            </td>
            <td>{label(ACTION, f.action_code)}</td>
            <td>{deadlineText(f.deadline_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export default function ReportDetail() {
  const { id } = useParams()
  const { data: r, error, loading, reload } = useApi(`/api/reports/${id}`)
  const [showOriginal, setShowOriginal] = useState(false)

  if (loading && !r) return <Loading />
  if (error) return <ErrorBox error={error} />

  const openFindings = r.findings.filter((f) => f.status === 'open')
  const worst = openFindings[0]?.risk_level
  const translated = r.title_de && r.title_de !== r.title
  const body = showOriginal ? r.body : (r.body_de || r.body)
  const contradictions = r.relations.filter((x) => x.relation_type === 'CONTRADICTION')

  return (
    <>
      <nav className="breadcrumb"><Link to="/reports">Meldungen</Link> / Meldung {r.id}</nav>
      <header className="page-header">
        <h1>{r.title_de || r.title}</h1>
        {translated && <p className="muted small">Original ({r.lang}): {r.title}</p>}
        <div className="badges">
          <RiskBadge level={worst} />
          <CategoryBadge category={r.summary?.category} />
          <TrustBadge label={r.trust?.trust_label} score={r.trust?.trust_score} />
        </div>
        <p className="muted small">
          {r.source_name} ({label(SOURCE_TYPE, r.source_type)}{r.is_primary_source && ', Primärquelle'}) ·{' '}
          {formatDate(r.published_at || r.fetched_at)} ·{' '}
          <a href={r.url} target="_blank" rel="noreferrer noopener">Originalmeldung öffnen ↗</a>
        </p>
        {r.dates?.first_known_at && r.dates.first_known_source !== 'report' && (
          <p className="small">
            <strong>Erstmals bekannt seit {formatDate(r.dates.first_known_at, false)}</strong>
            <span className="muted"> · {label(DATE_SOURCE, r.dates.first_known_source)}</span>
          </p>
        )}
      </header>

      {contradictions.length > 0 && (
        <div className="alert alert-warn">
          Andere Quellen widersprechen dieser Meldung in {contradictions.length} Punkt(en). Details unter „Andere Quellen“.
        </div>
      )}

      <div className="grid-2">
        <div className="stack">
          <Card title="Zusammenfassung">
            {r.summary ? (
              <>
                <p>{r.summary.summary_text}</p>
                {r.summary.key_claims?.length > 0 && (
                  <>
                    <h3>Kernaussagen</h3>
                    <ul>{r.summary.key_claims.map((c, i) => <Claim key={i} claim={c} />)}</ul>
                  </>
                )}
                <p className="muted small">Erstellt von {r.summary.model_name}, {formatDate(r.summary.analyzed_at)}</p>
              </>
            ) : <Empty>Diese Meldung wurde von der KI-Analyse noch nicht verarbeitet.</Empty>}
          </Card>

          <Card title={`Betrifft uns: ${openFindings.length} offene${openFindings.length === 1 ? 'r' : ''} Treffer`}>
            <Findings findings={r.findings} />
          </Card>

          <Card title="Andere Quellen zum selben Sachverhalt">
            {r.related.length === 0 && r.relations.length === 0 ? (
              <Empty>Keine anderen Quellen gefunden.</Empty>
            ) : (
              <>
                {r.relations.length > 0 && (
                  <ul className="relations">
                    {r.relations.map((x, i) => (
                      <li key={i} className={`relation relation-${x.relation_type.toLowerCase()}`}>
                        <strong>{label(RELATION, x.relation_type)}</strong> zu{' '}
                        <Link to={`/reports/${x.other_raw_item_id}`}>Meldung {x.other_raw_item_id}</Link>
                        <span className="muted"> ({label(CLAIM_TYPE, x.claim_type)})</span>
                        <div className="small">Hier: „{x.own_claim}“ · Dort: „{x.other_claim}“</div>
                        <div className="muted small">{x.reasoning}</div>
                      </li>
                    ))}
                  </ul>
                )}
                {r.related.length > 0 && (
                  <table className="table">
                    <thead><tr><th>Meldung</th><th>Quelle</th><th>Datum</th><th>Ähnlichkeit</th></tr></thead>
                    <tbody>
                      {r.related.map((x) => (
                        <tr key={x.id}>
                          <td><Link to={`/reports/${x.id}`}>{x.title}</Link></td>
                          <td>{x.source_name}<div className="muted small">{label(SOURCE_TYPE, x.source_type)}</div></td>
                          <td>{formatDate(x.published_at, false)}</td>
                          <td>{formatPercent(x.similarity)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </>
            )}
          </Card>

          <Card title="Meldungstext" actions={r.body_de && r.body_de !== r.body && (
            <button className="btn btn-ghost" onClick={() => setShowOriginal(!showOriginal)}>
              {showOriginal ? 'Übersetzung zeigen' : 'Original zeigen'}
            </button>
          )}>
            {body ? <div className="body-text">{body}</div> : <Empty>Kein Text vorhanden.</Empty>}
          </Card>
        </div>

        <div className="stack">
          <Card title="Bearbeitung">
            <StatusEditor path={`/api/reports/${r.id}/status`} current={r.status} onSaved={reload} />
          </Card>

          <Card title="Glaubwürdigkeit">
            {r.trust ? (
              <>
                <div className="trust-head">
                  <span className="big-number">{Math.round(r.trust.trust_score * 100)}</span>
                  <span className="muted">von 100</span>
                  <TrustBadge label={r.trust.trust_label} />
                </div>
                <dl className="factor-list">
                  {TRUST_PARTS.map(([key, text]) => (
                    <div key={key}><dt>{text}</dt><dd><Meter value={r.trust[key]} /> {formatPercent(r.trust[key])}</dd></div>
                  ))}
                </dl>
                <p className="small">{r.trust.reasoning}</p>
              </>
            ) : <Empty>Noch nicht bewertet.</Empty>}
          </Card>

          {r.cve_facts.length > 0 && (
            <Card title="Fakten zu den CVEs">
              {r.cve_facts.map((c) => (
                <div key={c.cve_id} className="cve">
                  <div className="row">
                    <a href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`} target="_blank" rel="noreferrer noopener">
                      <strong>{c.cve_id}</strong>
                    </a>
                    {c.kev_listed && <span className="badge risk-critical">Aktiv ausgenutzt (KEV)</span>}
                  </div>
                  <dl className="facts">
                    <div><dt>CVSS</dt><dd>{c.cvss_score ?? '–'} {c.cvss_severity && `(${c.cvss_severity})`}</dd></div>
                    <div><dt>EPSS</dt><dd>{formatPercent(c.epss_score)}</dd></div>
                    {c.kev_due_date && <div><dt>KEV-Frist</dt><dd>{formatDate(c.kev_due_date, false)}</dd></div>}
                  </dl>
                  {c.description && <p className="small muted">{c.description}</p>}
                </div>
              ))}
            </Card>
          )}

          {r.entities.length > 0 && (
            <Card title="Erkannte Begriffe">
              <div className="chips">
                {r.entities.map((e, i) => (
                  <span key={i} className="chip" title={e.entity_type}>
                    {e.normalized_name || e.name}{e.version_text && ` ${e.version_text}`}
                  </span>
                ))}
              </div>
            </Card>
          )}
        </div>
      </div>
    </>
  )
}
