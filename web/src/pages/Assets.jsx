import { Link } from 'react-router-dom'
import { Empty, ErrorBox, Loading, RiskBadge, useApi } from '../components/ui.jsx'
import { formatDate } from '../labels.js'

const ASSET_TYPE = {
  server: 'Server', firewall: 'Firewall', vpn_gateway: 'VPN-Gateway', client: 'Client', mail_server: 'Mailserver',
  database: 'Datenbank', web_application: 'Webanwendung', container_host: 'Container-Host',
  network_device: 'Netzwerkgerät', other: 'Sonstiges',
}

export default function Assets() {
  const { data, error, loading } = useApi('/api/assets')
  if (loading && !data) return <Loading />

  return (
    <>
      <header className="page-header">
        <h1>Inventar</h1>
        <p className="muted">Systeme des Unternehmens, mit denen jede Meldung abgeglichen wird. Die Daten verlassen das System nie.</p>
      </header>
      <ErrorBox error={error} />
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
          <p className="muted small">Stand der Daten: {formatDate(data.reduce((m, a) => (a.updated_at > m ? a.updated_at : m), ''))}</p>
        </div>
      ))}
    </>
  )
}
