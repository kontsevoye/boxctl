import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { watchConnectionStream } from './connection-stream'

class MockSource extends EventTarget {
  static CLOSED = 2
  static instances: MockSource[] = []
  readyState = 0
  onopen?: () => void
  onerror?: () => void
  close = vi.fn()

  constructor(readonly url: string, readonly options: EventSourceInit) {
    super()
    MockSource.instances.push(this)
  }

  reject() {
    this.readyState = MockSource.CLOSED
    this.onerror?.()
  }
}

function latest() {
  return MockSource.instances.at(-1)!
}

describe('connection stream recovery', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    MockSource.instances = []
    vi.stubGlobal('EventSource', MockSource)
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.useRealTimers()
  })

  it('lets CONNECTING retry natively and replaces a CLOSED source with capped backoff', () => {
    const handlers = { open: vi.fn(), disconnect: vi.fn(), connections: vi.fn() }
    const stop = watchConnectionStream(handlers)
    latest().onerror?.()
    expect(vi.getTimerCount()).toBe(0)
    for (const delay of [1000, 2000, 4000, 8000, 16000, 30000, 30000]) {
      const previous = latest()
      previous.reject()
      previous.reject()
      expect(vi.getTimerCount()).toBe(1)
      vi.advanceTimersByTime(delay - 1)
      expect(latest()).toBe(previous)
      vi.advanceTimersByTime(1)
      expect(latest()).not.toBe(previous)
      expect(latest().options.withCredentials).toBe(true)
      previous.dispatchEvent(new MessageEvent('connections', { data: 'stale' }))
    }
    latest().onopen?.()
    const first = new MessageEvent('connections', { data: 'retained closure' })
    latest().dispatchEvent(first)
    expect(handlers.connections.mock.calls).toEqual([[first]])
    latest().reject()
    const failed = latest()
    vi.advanceTimersByTime(1000)
    expect(latest()).not.toBe(failed)
    stop()
    expect(latest().close).toHaveBeenCalledOnce()
  })

  it('cancels the pending retry and ignores retired callbacks on unmount', () => {
    const handlers = { open: vi.fn(), disconnect: vi.fn(), connections: vi.fn() }
    const stop = watchConnectionStream(handlers)
    const source = latest()
    source.reject()
    stop()
    source.onopen?.()
    source.onerror?.()
    source.dispatchEvent(new MessageEvent('connections', { data: 'late' }))
    vi.runAllTimers()
    expect(MockSource.instances).toHaveLength(1)
    expect(handlers.open).not.toHaveBeenCalled()
    expect(handlers.disconnect).toHaveBeenCalledOnce()
    expect(handlers.connections).not.toHaveBeenCalled()
  })
})
