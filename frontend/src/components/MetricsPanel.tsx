import { useState, type FormEvent } from 'react'
import { APIError, endpointUnavailable, request } from '../api'
import { useQuery } from '../hooks'
import { useI18n } from '../i18n'
import { ErrorPanel } from './Common'

interface MetricsSettings {
  revision: number
  enabled: boolean
  mode: 'native' | 'automatic' | 'active'
  url: string
  intervalSeconds: number
  timeoutSeconds: number
  allowedCIDRs: string
  proxyDetails: boolean
  clients: boolean
  domains: 'off' | 'registered' | 'full'
  clientDomains: boolean
  labelLimit: number
}

const path = '/settings/metrics'

export function MetricsPanel() {
  const { t } = useI18n()
  const query = useQuery<MetricsSettings>(path)
  const [draft, setDraft] = useState<MetricsSettings>()
  const [rotate, setRotate] = useState(false)
  const [token, setToken] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const form = draft ?? query.data
  if (query.error && !form && !endpointUnavailable(query.error)) return <ErrorPanel error={query.error} onRetry={query.reload} />
  if (!form) return null

  function update(patch: Partial<MetricsSettings>) {
    if (!form) return
    const next = { ...form, ...patch }
    if (!next.clients || next.domains === 'off') next.clientDomains = false
    if (!next.enabled) setRotate(false)
    setDraft(next)
    setMessage('')
    setError('')
  }

  async function save(event: FormEvent) {
    event.preventDefault()
    if (!form || busy) return
    setBusy(true)
    setError('')
    try {
      const { token, ...saved } = await request<MetricsSettings & { token?: string }>(path, {
        method: 'PUT', body: JSON.stringify({ ...form, rotateToken: rotate }),
      })
      setToken(token ?? '')
      setDraft(saved)
      setRotate(false)
      setMessage(t('metricsSaved'))
      query.reload()
    } catch (reason) {
      setError(reason instanceof APIError && reason.status === 409 ? t('metricsConflict')
        : reason instanceof APIError && reason.status === 400 ? t('metricsInvalid') : String(reason))
    } finally { setBusy(false) }
  }

  return <form className="settings-form metrics-form" onSubmit={save}>
    <section className="du-card panel settings-section">
      <div className="settings-section-heading"><h2>Prometheus</h2><p>{t('metricsHint')}</p></div>
      <fieldset className="settings-fields" disabled={busy}>
        <label className="metrics-toggle"><input type="checkbox" checked={form.enabled} onChange={e => update({ enabled: e.target.checked })} />{t('metricsEnable')}</label>
        {form.enabled && <>
          <label>{t('metricsNetworks')}
            <input className="du-input" value={form.allowedCIDRs} onChange={e => update({ allowedCIDRs: e.target.value })} placeholder="192.168.1.10/32, fd00::/64" maxLength={1024} />
            <small>{t('metricsNetworksHint')}</small>
          </label>
          <div className="form-grid">
            <label>{t('metricsMode')}<select className="du-select" value={form.mode} onChange={e => update({ mode: e.target.value as MetricsSettings['mode'] })}>
              <option value="native">{t('metricsNative')}</option><option value="automatic">{t('metricsAutomatic')}</option><option value="active">{t('metricsActive')}</option>
            </select></label>
            <label>{t('metricsInterval')}<input className="du-input" type="number" required min={30} max={86400} value={form.intervalSeconds || ''} onChange={e => update({ intervalSeconds: Number(e.target.value) })} /></label>
            {form.mode !== 'native' && <>
              <label>{t('metricsURL')}<input className="du-input" type="url" required maxLength={2048} value={form.url} onChange={e => update({ url: e.target.value })} /></label>
              <label>{t('metricsTimeout')}<input className="du-input" type="number" required min={1} max={15} value={form.timeoutSeconds || ''} onChange={e => update({ timeoutSeconds: Number(e.target.value) })} /></label>
            </>}
            <label>{t('metricsDomains')}<select className="du-select" value={form.domains} onChange={e => update({ domains: e.target.value as MetricsSettings['domains'] })}>
              <option value="off">{t('metricsOff')}</option><option value="registered">{t('metricsRegistered')}</option><option value="full">{t('metricsFull')}</option>
            </select></label>
            <label>{t('metricsLimit')}<input className="du-input" type="number" required min={1} max={4096} value={form.labelLimit || ''} onChange={e => update({ labelLimit: Number(e.target.value) })} /></label>
          </div>
          <div className="metrics-toggles">
            <label className="metrics-toggle"><input type="checkbox" checked={form.proxyDetails} onChange={e => update({ proxyDetails: e.target.checked })} />{t('metricsNodes')}</label>
            <label className="metrics-toggle"><input type="checkbox" checked={form.clients} onChange={e => update({ clients: e.target.checked })} />{t('metricsClients')}</label>
            <label className="metrics-toggle"><input type="checkbox" disabled={!form.clients || form.domains === 'off'} checked={form.clientDomains} onChange={e => update({ clientDomains: e.target.checked })} />{t('metricsPairs')}</label>
          </div>
          {query.data?.enabled && <label className="metrics-toggle"><input type="checkbox" checked={rotate} onChange={e => setRotate(e.target.checked)} />{t('metricsRotate')}</label>}
        </>}
        {!form.enabled && query.data?.enabled && <small>{t('metricsRevoke')}</small>}
        {token && <label>{t('metricsOnce')}<input className="du-input" readOnly value={token} onFocus={e => e.currentTarget.select()} /></label>}
        {error && <div role="alert" className="field-error">{error}</div>}
        {message && <div role="status">{message}</div>}
        <button type="submit" className="du-btn du-btn-primary" disabled={!rotate && JSON.stringify(form) === JSON.stringify(query.data)}>{t('metricsSave')}</button>
      </fieldset>
    </section>
  </form>
}
