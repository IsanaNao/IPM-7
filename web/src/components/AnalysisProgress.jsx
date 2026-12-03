import { Link } from 'react-router-dom'
import { formatDate } from '../labels.js'

// Fortschritt der Pipeline: wie viele Meldungen M2 schon analysiert hat und wie viele noch warten.
export default function AnalysisProgress({ progress, compact = false }) {
  if (!progress || !progress.total) return null
  const { total, analyzed, translation_pending: translating, analysis_failed: failed, last_analyzed_at: last } = progress
  const waiting = total - analyzed
  const pct = Math.floor((analyzed / total) * 100)

  return (
    <div className={`progress ${compact ? 'progress-compact' : ''}`}>
      <div className="progress-head">
        <span><strong>{analyzed}</strong> von {total} Meldungen analysiert ({pct} %)</span>
        {waiting > 0 && (
          <Link to="/reports?analyzed=false" className="small">{waiting} warten auf die KI-Analyse</Link>
        )}
      </div>
      <div className="progress-bar" role="progressbar" aria-valuemin={0} aria-valuemax={total} aria-valuenow={analyzed}
           aria-label="Analysierte Meldungen">
        <span style={{ width: `${(analyzed / total) * 100}%` }} />
      </div>
      {!compact && (
        <div className="muted small">
          {translating > 0 && <>{translating} noch in der Übersetzung · </>}
          {failed > 0 && <span className="tone-bad">{failed} fehlgeschlagen, werden erneut versucht · </span>}
          Letzte Analyse: {formatDate(last)}
        </div>
      )}
    </div>
  )
}
