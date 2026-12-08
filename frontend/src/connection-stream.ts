import { connectionsStreamURL } from './api'

const initialRetryMs = 1000
const maxRetryMs = 30000

export function watchConnectionStream(handlers: {
  open: () => void
  disconnect: () => void
  connections: (event: MessageEvent<string>) => void
}) {
  let active: EventSource | undefined
  let retry: ReturnType<typeof setTimeout> | undefined
  let delay = initialRetryMs

  const connect = () => {
    const source = new EventSource(connectionsStreamURL(), { withCredentials: true })
    active = source
    source.onopen = () => {
      if (active !== source) return
      delay = initialRetryMs
      handlers.open()
    }
    source.addEventListener('connections', (event: MessageEvent<string>) => {
      if (active === source) handlers.connections(event)
    })
    source.onerror = () => {
      if (active !== source) return
      handlers.disconnect()
      // CONNECTING belongs to the browser's native SSE retry loop. An HTTP
      // rejection can leave the object permanently CLOSED.
      if (source.readyState !== EventSource.CLOSED) return
      active = undefined
      source.close()
      retry = setTimeout(connect, delay)
      delay = Math.min(delay * 2, maxRetryMs)
    }
  }

  connect()
  return () => {
    clearTimeout(retry)
    active?.close()
    active = undefined
  }
}
