import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import { Card, Empty, ErrorBox, Loading, StatusBadge, TrustBadge, useApi } from '../components/ui.jsx'
import { CATEGORY, STATUS, TRUST, formatDate, label } from '../labels.js'

const TARGETS = { irrelevant: 'Nicht relevant', done: 'Erledigt', in_progress: 'In Bearbeitung' }
const FROM = { new: 'nur Meldungen mit Status „Neu“', open: 'Meldungen mit Status „Neu“ oder „In Bearbeitung“' }

// Typische Szenarien als Startpunkt
const TEMPLATES = [
  { name: 'Alte unbestätigte Meldungen', target_status: 'irrelevant', min_age_days: 30, max_trust: 0.5,
    hint: 'Älter als 30 Tage und wenig glaubwürdig: wird nicht mehr relevant.' },
  { name: 'Widersprüchliche Meldungen ohne Bezug', target_status: 'irrelevant', trust_labels: ['CONTRADICTORY'], affected: false,
    hint: 'Andere Quellen widersprechen, und kein eigenes System ist betroffen.' },
  { name: 'Betrifft uns nicht', target_status: 'done', min_age_days: 14, affected: false,
    hint: 'Nach 14 Tagen ohne Treffer im eigenen Inventar abhaken.' },
  { name: 'Regulatorik und Geopolitik ohne Bezug', target_status: 'irrelevant', categories: ['REGULATION', 'GEOPOLITICS'], affected: false,
    hint: 'Allgemeine Nachrichten ohne betroffenes System.' },
  { name: 'Bestätigte Treffer vormerken', target_status: 'in_progress', trust_labels: ['CONFIRMED'], affected: true,
    hint: 'Bestätigte Meldungen mit eigenem betroffenem System direkt in Bearbeitung nehmen.' },
]

const EMPTY = { name: '', is_active: true, from_status: 'new', target_status: 'irrelevant', min_age_days: null,
                max_trust: null, trust_labels: null, categories: null, affected: null }

function describe(rule) {
  const parts = []
  if (rule.min_age_days) parts.push(`älter als ${rule.min_age_days} Tage`)
  if (rule.max_trust) parts.push(`Glaubwürdigkeit unter ${Math.round(rule.max_trust * 100)} %`)
  if (rule.trust_labels?.length) parts.push(`bewertet als ${rule.trust_labels.map((l) => label(TRUST, l)).join(' oder ')}`)
  if (rule.categories?.length) parts.push(`Kategorie ${rule.categories.map((c) => label(CATEGORY, c)).join(' oder ')}`)
  if (rule.affected === true) parts.push('betrifft eigene Systeme')
  if (rule.affected === false) parts.push('betrifft keine eigenen Systeme')
  return parts.join(' und ')
}

function toggleIn(list, value) {
  const set = new Set(list || [])
  set.has(value) ? set.delete(value) : set.add(value)
  return set.size ? [...set] : null
}

// ---------------------------------------------------------------- Formular mit Live-Vorschau

function RuleForm({ initial, onCancel, onSaved }) {
  const [rule, setRule] = useState({ ...EMPTY, ...initial })
  const [preview, setPreview] = useState(null)
  const [error, setError] = useState(null)
  const set = (changes) => setRule((r) => ({ ...r, ...changes }))
  const hasCondition = ['min_age_days', 'max_trust', 'trust_labels', 'categories', 'affected'].some((k) => rule[k] !== null && rule[k] !== undefined)

  // Vorschau neu berechnen, sobald sich die Regel aendert (kurz verzoegert)
  const key = JSON.stringify([rule.from_status, rule.target_status, rule.min_age_days, rule.max_trust, rule.trust_labels, rule.categories, rule.affected])
  useEffect(() => {
    if (!hasCondition) { setPreview(null); return undefined }
    const timer = setTimeout(() => {
      api('/api/status-rules/preview', { method: 'POST', body: { ...rule, name: rule.name || 'Vorschau' } })
        .then(setPreview).catch(() => setPreview(null))
    }, 300)
    return () => clearTimeout(timer)
  }, [key]) // eslint-disable-line react-hooks/exhaustive-deps

  async function submit(event) {
    event.preventDefault()
    setError(null)
    const body = { ...rule }
    for (const k of ['id', 'last_run_at', 'last_run_count', 'created_at', 'updated_at']) delete body[k]
    try {
      await api(initial.id ? `/api/status-rules/${initial.id}` : '/api/status-rules', { method: initial.id ? 'PATCH' : 'POST', body })
      onSaved()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <form onSubmit={submit} className="rule-form">
      <ErrorBox error={error} />
      <label className="field"><span>Name der Regel</span>
        <input value={rule.name} onChange={(e) => set({ name: e.target.value })} required maxLength={200}
               placeholder="z. B. Alte unbestätigte Meldungen" /></label>

      <fieldset className="rule-block">
        <legend>Wenn eine Meldung …</legend>
        <div className="rule-line">
          <label className="check"><input type="checkbox" checked={rule.min_age_days !== null}
            onChange={(e) => set({ min_age_days: e.target.checked ? 30 : null })} /> älter ist als</label>
          <input type="number" min="1" max="3650" className="num-input" disabled={rule.min_age_days === null}
                 value={rule.min_age_days ?? ''} onChange={(e) => set({ min_age_days: e.target.value ? Number(e.target.value) : 1 })} /> Tage
        </div>
        <div className="rule-line">
          <label className="check"><input type="checkbox" checked={rule.max_trust !== null}
            onChange={(e) => set({ max_trust: e.target.checked ? 0.5 : null })} /> eine Glaubwürdigkeit unter</label>
          <input type="number" min="1" max="100" step="1" className="num-input" disabled={rule.max_trust === null}
                 value={rule.max_trust === null ? '' : Math.round(rule.max_trust * 100)}
                 onChange={(e) => set({ max_trust: Math.min(100, Math.max(1, Number(e.target.value) || 1)) / 100 })} /> % hat
        </div>
        <div className="rule-line">
          <span>bewertet ist als</span>
          {Object.entries(TRUST).map(([k, t]) => (
            <label key={k} className="check chip-check"><input type="checkbox" checked={rule.trust_labels?.includes(k) || false}
              onChange={() => set({ trust_labels: toggleIn(rule.trust_labels, k) })} /> {t}</label>
          ))}
        </div>
        <div className="rule-line">
          <span>zur Kategorie gehört</span>
          {Object.entries(CATEGORY).map(([k, t]) => (
            <label key={k} className="check chip-check"><input type="checkbox" checked={rule.categories?.includes(k) || false}
              onChange={() => set({ categories: toggleIn(rule.categories, k) })} /> {t}</label>
          ))}
        </div>
        <div className="rule-line">
          <span>eigene Systeme betrifft</span>
          <select value={rule.affected === null ? '' : String(rule.affected)}
                  onChange={(e) => set({ affected: e.target.value === '' ? null : e.target.value === 'true' })}>
            <option value="">egal</option>
            <option value="true">ja, mit offenem Treffer</option>
            <option value="false">nein, kein Treffer</option>
          </select>
        </div>
        <p className="muted small">Nicht angehakte Bedingungen spielen keine Rolle. Alle angehakten müssen zutreffen.</p>
      </fieldset>

      <fieldset className="rule-block">
        <legend>… dann</legend>
        <div className="rule-line">
          <span>Status setzen auf</span>
          <select value={rule.target_status} onChange={(e) => set({ target_status: e.target.value })}>
            {Object.entries(TARGETS).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
          </select>
        </div>
        <div className="rule-line">
          <span>Gilt für</span>
          <select value={rule.from_status} onChange={(e) => set({ from_status: e.target.value })}>
            {Object.entries(FROM).map(([k, t]) => <option key={k} value={k}>{t}</option>)}
          </select>
        </div>
        {rule.from_status === 'open' && (
          <p className="small tone-warn">Achtung: Die Regel ändert dann auch Meldungen, die jemand gerade bearbeitet.</p>
        )}
      </fieldset>

      <div className="rule-preview">
        {!hasCondition ? (
          <span className="muted">Mindestens eine Bedingung anhaken.</span>
        ) : !preview ? (
          <span className="muted">Vorschau wird berechnet …</span>
        ) : (
          <>
            <strong>Trifft jetzt auf {preview.count} Meldung{preview.count === 1 ? '' : 'en'} zu</strong>
            {preview.sample.length > 0 && (
              <ul className="small">
                {preview.sample.map((m) => (
                  <li key={m.id}>
                    <Link to={`/reports/${m.id}`} target="_blank">{m.title}</Link>{' '}
                    <span className="muted">· {formatDate(m.published_at, false)}</span>{' '}
                    {m.trust_label && <TrustBadge label={m.trust_label} score={m.trust_score} />}
                  </li>
                ))}
                {preview.count > preview.sample.length && <li className="muted">… und {preview.count - preview.sample.length} weitere</li>}
              </ul>
            )}
          </>
        )}
      </div>

      <div className="row">
        <button className="btn btn-primary" disabled={!hasCondition}>{initial.id ? 'Speichern' : 'Regel anlegen'}</button>
        <button type="button" className="btn btn-ghost" onClick={onCancel}>Abbrechen</button>
      </div>
    </form>
  )
}

// ---------------------------------------------------------------- Seite

export default function Automation() {
  const { data: rules, error, loading, reload } = useApi('/api/status-rules')
  const [editing, setEditing] = useState(null)
  const [actionError, setActionError] = useState(null)
  const [runResult, setRunResult] = useState(null)

  async function act(fn) {
    setActionError(null)
    try {
      await fn()
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  async function runAll() {
    setRunResult(null)
    await act(async () => setRunResult(await api('/api/status-rules/run', { method: 'POST' })))
  }

  if (loading && !rules) return <Loading />
  return (
    <>
      <header className="page-header page-header-actions">
        <div>
          <h1>Automatik</h1>
          <p className="muted">
            Regeln setzen den Bearbeitungsstatus von Meldungen automatisch, z. B. alte, unbestätigte Meldungen auf „Nicht relevant“.
            Sie laufen alle 15 Minuten und ändern standardmäßig nur Meldungen, die noch niemand bearbeitet hat.
          </p>
        </div>
        <div className="row">
          {rules?.some((r) => r.is_active) && <button className="btn" onClick={runAll}>Jetzt anwenden</button>}
          {!editing && <button className="btn btn-primary" onClick={() => setEditing(EMPTY)}>Regel hinzufügen</button>}
        </div>
      </header>
      <ErrorBox error={error || actionError} />
      {runResult && (
        <div className="alert alert-ok">
          {runResult.applied === 0 ? 'Angewendet: keine Meldung musste geändert werden.'
            : `Angewendet: ${runResult.applied} Meldung${runResult.applied === 1 ? '' : 'en'} geändert`
              + ` (${runResult.rules.filter((r) => r.applied).map((r) => `${r.name}: ${r.applied}`).join(', ')}).`}
        </div>
      )}

      {editing && (
        <Card title={editing.id ? `Regel bearbeiten: ${editing.name}` : 'Neue Regel'}>
          <RuleForm initial={editing} onCancel={() => setEditing(null)} onSaved={() => { setEditing(null); reload() }} />
        </Card>
      )}

      {!editing && (
        <Card title="Vorlagen">
          <div className="templates">
            {TEMPLATES.map(({ hint, ...t }) => (
              <button key={t.name} className="template" onClick={() => setEditing({ ...EMPTY, ...t })}>
                <strong>{t.name}</strong>
                <span className="muted small">{hint}</span>
              </button>
            ))}
          </div>
        </Card>
      )}

      {rules && (
        <Card title="Regeln">
          {rules.length === 0 ? <Empty>Noch keine Regeln. Am einfachsten mit einer Vorlage beginnen.</Empty> : (
            <table className="table">
              <thead><tr><th>Regel</th><th>Dann</th><th>Zuletzt</th><th>Aktiv</th><th /></tr></thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id} className={r.is_active ? '' : 'row-resolved'}>
                    <td>
                      <strong>{r.name}</strong>
                      <div className="small">Wenn {describe(r)}</div>
                      <div className="muted small">{FROM[r.from_status]}</div>
                    </td>
                    <td><StatusBadge status={r.target_status} /></td>
                    <td className="small">
                      {r.last_run_at ? <>{formatDate(r.last_run_at)}<div className="muted">{r.last_run_count} geändert</div></> : <span className="muted">noch nicht</span>}
                    </td>
                    <td>
                      <input type="checkbox" checked={r.is_active} aria-label="Regel aktiv"
                             onChange={(e) => act(() => api(`/api/status-rules/${r.id}`, { method: 'PATCH', body: { is_active: e.target.checked } }))} />
                    </td>
                    <td className="actions">
                      <button className="btn btn-small" onClick={() => setEditing(r)}>Bearbeiten</button>
                      <button className="btn btn-small btn-danger"
                              onClick={() => window.confirm(`Regel „${r.name}“ löschen? Bereits geänderte Meldungen bleiben, wie sie sind.`)
                                && act(() => api(`/api/status-rules/${r.id}`, { method: 'DELETE' }))}>Löschen</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="muted small spacer">
            Jede geänderte Meldung bekommt eine Notiz mit dem Namen der Regel, und jeder Lauf steht im Änderungsprotokoll.
            Status „{label(STATUS, 'new')}“ bedeutet: noch niemand hat die Meldung angesehen.
          </p>
        </Card>
      )}
    </>
  )
}
