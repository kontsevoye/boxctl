import { useState, type FormEvent } from 'react'
import { APIError, endpointUnavailable, request } from '../api'
import { useQuery } from '../hooks'
import { useI18n } from '../i18n'
import { ErrorPanel } from './Common'

interface Settings {
  revision: number
  enabled: boolean
  endpoint: string
  includeCore: boolean
  minLevel: string
}
interface Status extends Settings {
  hasToken: boolean
  sent: number
  dropped: number
  lastError?: string
}

const path = '/settings/otel'

export function LogExportPanel() {
  const { t } = useI18n()
  const query = useQuery<Status>(path)
  const [draft, setDraft] = useState<Settings>()
  const [token, setToken] = useState('')
  const [clear, setClear] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const form = draft ?? query.data
  if (query.error && !endpointUnavailable(query.error)) return <ErrorPanel error={query.error} onRetry={query.reload} />
  if (!form || !query.data) return null
  const status = query.data
  const replace = status.hasToken && form.endpoint.trim() !== status.endpoint && !clear
  function edit(patch: Partial<Settings>) {
    if (form) setDraft({ ...form, ...patch })
    setSaved(false)
    setError('')
  }
  async function save(event: FormEvent) {
    event.preventDefault()
    if (!form || busy) return
    setBusy(true)
    setError('')
    const { enabled, endpoint, minLevel, includeCore, revision } = form
    try {
      await request<Status>(path, { method: 'PUT', body: JSON.stringify({
        revision, enabled, endpoint, minLevel, includeCore, token, clearToken: clear,
      }) })
      setDraft(undefined)
      setToken('')
      setClear(false)
      setSaved(true)
      query.reload()
    } catch (reason) {
      setError(reason instanceof APIError && reason.status === 409 ? t('metricsConflict')
        : reason instanceof APIError && reason.status === 400 ? t('otelInvalid') : String(reason))
    } finally { setBusy(false) }
  }
  return <form className="settings-form metrics-form" onSubmit={save}>
    <section className="du-card panel settings-section">
      <div className="settings-section-heading"><h2>OpenTelemetry</h2><p>{t('otelHint')}</p></div>
      <fieldset className="settings-fields" disabled={busy}>
        <label className="metrics-toggle"><input type="checkbox" checked={form.enabled} onChange={e => edit({ enabled: e.target.checked })} />{t('otelEnable')}</label>
        <label>{t('otelEndpoint')}
          <input type="url" className="du-input" placeholder="https://otel.lan/v1/logs" required={form.enabled} maxLength={2048} value={form.endpoint} onChange={e => edit({ endpoint: e.target.value })} />
        </label>
        <div className="form-grid">
          <label>{t('otelLevel')}<select className="du-select" value={form.minLevel} onChange={e => edit({ minLevel: e.target.value })}>
            {['debug', 'info', 'warn', 'error'].map(level => <option key={level} value={level}>{level.toUpperCase()}</option>)}
          </select></label>
          <label>{t('otelToken')}<input className="du-input" type="password" autoComplete="new-password" maxLength={4096} value={token} required={replace} disabled={clear}
            placeholder={status.hasToken && !clear ? t('otelStored') : ''} onChange={e => { edit({}); setToken(e.target.value) }} /></label>
        </div>
        {replace && <small>{t('otelReplace')}</small>}
        {status.hasToken && <label className="metrics-toggle"><input type="checkbox" checked={clear} onChange={e => { edit({}); setClear(e.target.checked); setToken('') }} />{t('otelClear')}</label>}
        <label className="metrics-toggle"><input type="checkbox" checked={form.includeCore} onChange={e => edit({ includeCore: e.target.checked })} />{t('otelCore')}</label>
        <small>{t('otelPrivacy')}</small>
        <div className="metrics-toggles"><span>{t('otelSent')} {status.sent} · {t('otelDropped')} {status.dropped}</span>
          {status.lastError && <span className="field-error"> · {status.lastError}</span>}
          <button type="button" className="du-btn" disabled={query.loading} onClick={query.reload}>{t('otelRefresh')}</button>
        </div>
        {error && <div role="alert" className="field-error">{error}</div>}
        {saved && <div role="status">{t('otelSaved')}</div>}
        <button className="du-btn du-btn-primary" disabled={!draft || query.loading} type="submit">{t('otelSave')}</button>
      </fieldset>
    </section>
  </form>
}
