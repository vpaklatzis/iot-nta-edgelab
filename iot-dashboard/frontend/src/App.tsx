import { useCallback, useEffect, useRef, useState } from 'react'
import { csvHref, fetchClassifications, fetchClassificationStats, fetchPackets, fetchStats } from './api'
import { ArchitectureDiagram } from './components/ArchitectureDiagram'
import { PacketTable } from './components/PacketTable'
import { ClassificationTable } from './components/ClassificationTable'
import { ClassificationDetail } from './components/ClassificationDetail'
import type {
  Classification,
  ClassificationListResponse,
  ClassificationStatsResponse,
  Filters,
  PacketListResponse,
  StatsResponse,
} from './types'
import './App.css'

const PAGE_SIZE = 50
const DEFAULT_POLL_MS = 5_000
const APP_TITLE = 'IoT NTA Dashboard'
const PPS_HISTORY = 32

const DEFAULT_FILTERS: Filters = {
  label: '', ip_src: '', ip_dst: '',
  device_id: '', coap_code: '', from_ns: '', to_ns: '',
  is_dropped: '',
}

const FILTER_KEYS: (keyof Filters)[] = [
  'label', 'ip_src', 'ip_dst', 'device_id', 'coap_code', 'is_dropped', 'from_ns', 'to_ns',
]
const POLL_OPTIONS = [2000, 5000, 10000]

// Historical time-range presets (relative to "now" at selection).
const RANGE_PRESETS: Record<string, number> = {
  '15m': 15 * 60_000,
  '1h': 60 * 60_000,
  '6h': 6 * 60 * 60_000,
  '24h': 24 * 60 * 60_000,
}

interface HistRange { preset: string; fromNs: string; toNs: string }

function makeRange(preset: string): HistRange | null {
  const durMs = RANGE_PRESETS[preset]
  if (!durMs) return null
  const nowNs = Date.now() * 1_000_000
  return { preset, fromNs: String(nowNs - durMs * 1_000_000), toNs: String(nowNs) }
}

function rangeFromUrl(): HistRange | null {
  return makeRange(new URLSearchParams(window.location.search).get('range') ?? '')
}

// ── Deep-link / persistence helpers ──────────────────────────────────────────
function filtersFromUrl(): Filters {
  const p = new URLSearchParams(window.location.search)
  const f: Filters = { ...DEFAULT_FILTERS }
  for (const k of FILTER_KEYS) {
    const v = p.get(k)
    if (v != null) f[k] = v
  }
  return f
}

function clsFilterFromUrl(): string {
  return new URLSearchParams(window.location.search).get('cls') ?? ''
}

function pollFromStorage(): number {
  try {
    const v = Number(localStorage.getItem('iot-poll'))
    return POLL_OPTIONS.includes(v) ? v : DEFAULT_POLL_MS
  } catch { return DEFAULT_POLL_MS }
}

// Reflect filter/view state in the URL so a filtered or windowed view is
// shareable and survives reload. replaceState keeps history clean while typing.
function syncUrl(filters: Filters, cls: string, rangePreset: string) {
  const p = new URLSearchParams()
  for (const k of FILTER_KEYS) {
    if (filters[k]) p.set(k, filters[k])
  }
  if (cls) p.set('cls', cls)
  if (rangePreset) p.set('range', rangePreset)
  const qs = p.toString()
  window.history.replaceState(null, '', qs ? `${window.location.pathname}?${qs}` : window.location.pathname)
}

export default function App() {
  // ── Data state ──────────────────────────────────────────────────────────────
  const [stats, setStats] = useState<StatsResponse | null>(null)

  const [packets, setPackets] = useState<PacketListResponse | null>(null)
  const [packetsLoading, setPacketsLoading] = useState(true)

  const [filters, setFilters] = useState<Filters>(filtersFromUrl)
  const [offset, setOffset] = useState(0)

  const [clsStats, setClsStats] = useState<ClassificationStatsResponse | null>(null)

  const [cls, setCls] = useState<ClassificationListResponse | null>(null)
  const [clsLoading, setClsLoading] = useState(true)
  const [clsOffset, setClsOffset] = useState(0)
  const [clsLabelFilter, setClsLabelFilter] = useState(clsFilterFromUrl)

  const [pollMs, setPollMs] = useState(pollFromStorage)

  // Historical time-range scope (null = live). Applies to packets + classifications.
  const [histRange, setHistRange] = useState<HistRange | null>(rangeFromUrl)

  // Live push (SSE) connection state.
  const [sseConnected, setSseConnected] = useState(false)
  const sseConnectedRef = useRef(false)

  // ── Cross-quadrant interaction state ────────────────────────────────────────
  const [highlightedNodes, setHighlightedNodes] = useState<string[]>([])
  const [scrollToClassificationId, setScrollToClassificationId] = useState<number | null>(null)
  const [detailWindow, setDetailWindow] = useState<Classification | null>(null)
  const [attackAlertActive, setAttackAlertActive] = useState(false)
  const prevAttackCountRef = useRef(0)

  // ── Data-liveness tracking ──────────────────────────────────────────────────
  // Last successful-fetch epoch (ms) per source. A 2s clock tick forces staleness
  // to re-evaluate even while polls keep failing, so the UI flips to OFFLINE/STALE
  // instead of latching forever on the last good snapshot.
  const freshRef = useRef({ stats: 0, packets: 0, cls: 0 })
  const [clock, setClock] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setClock(Date.now()), 2000)
    return () => clearInterval(id)
  }, [])

  // ── Persistence: poll interval (localStorage) + filters/window (URL) ─────────
  useEffect(() => {
    try { localStorage.setItem('iot-poll', String(pollMs)) } catch { /* ignore */ }
  }, [pollMs])
  useEffect(() => { syncUrl(filters, clsLabelFilter, histRange?.preset ?? '') }, [filters, clsLabelFilter, histRange])

  // ── pkt/s sparkline history ─────────────────────────────────────────────────
  const [ppsHistory, setPpsHistory] = useState<number[]>([])

  // Apply a stats snapshot from either the poll or the SSE push: update the
  // header, sparkline buffer, freshness, and the attack-alert rising edge.
  const applyStats = useCallback((s: StatsResponse) => {
    setStats(s)
    freshRef.current.stats = Date.now()
    setPpsHistory(prev => [...prev, s.packets_per_second].slice(-PPS_HISTORY))
    if (prevAttackCountRef.current === 0 && s.attack_count > 0) {
      setAttackAlertActive(true)
      setTimeout(() => setAttackAlertActive(false), 3000)
    }
    prevAttackCountRef.current = s.attack_count
  }, [])

  // ── Multi-modal attack alert: desktop notification + tab-title flash + beep ──
  const [alertsEnabled, setAlertsEnabled] = useState(() => {
    try { return localStorage.getItem('iot-alerts') === '1' } catch { return false }
  })
  const alertsEnabledRef = useRef(alertsEnabled)
  useEffect(() => { alertsEnabledRef.current = alertsEnabled }, [alertsEnabled])
  const audioCtxRef = useRef<AudioContext | null>(null)
  const titleFlashRef = useRef<number | null>(null)

  function primeAudio() {
    try {
      const Ctx = window.AudioContext ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
      if (!Ctx) return
      const ctx = audioCtxRef.current ?? (audioCtxRef.current = new Ctx())
      if (ctx.state === 'suspended') ctx.resume()
    } catch { /* audio unavailable */ }
  }

  function beep() {
    primeAudio()
    const ctx = audioCtxRef.current
    if (!ctx) return
    const t = ctx.currentTime
    ;[0, 0.18].forEach((dt, i) => {
      const osc = ctx.createOscillator()
      const gain = ctx.createGain()
      osc.type = 'sine'
      osc.frequency.value = i === 0 ? 740 : 988
      gain.gain.setValueAtTime(0.0001, t + dt)
      gain.gain.exponentialRampToValueAtTime(0.16, t + dt + 0.02)
      gain.gain.exponentialRampToValueAtTime(0.0001, t + dt + 0.15)
      osc.connect(gain); gain.connect(ctx.destination)
      osc.start(t + dt); osc.stop(t + dt + 0.16)
    })
  }

  function stopTitleFlash() {
    if (titleFlashRef.current != null) {
      clearInterval(titleFlashRef.current)
      titleFlashRef.current = null
    }
    document.title = APP_TITLE
  }

  function startTitleFlash() {
    // If the operator is already looking, the in-page sonar/spine/caret suffice.
    if (document.visibilityState === 'visible' || titleFlashRef.current != null) return
    let on = false
    titleFlashRef.current = window.setInterval(() => {
      document.title = on ? APP_TITLE : '\u{1F6A8} ATTACK DETECTED'
      on = !on
    }, 900)
  }

  // Restore the title as soon as the operator returns to the tab.
  useEffect(() => {
    const onVisible = () => { if (document.visibilityState === 'visible') stopTitleFlash() }
    document.addEventListener('visibilitychange', onVisible)
    window.addEventListener('focus', stopTitleFlash)
    return () => {
      document.removeEventListener('visibilitychange', onVisible)
      window.removeEventListener('focus', stopTitleFlash)
      stopTitleFlash()
    }
  }, [])

  // Fire the multi-modal alert once, on the rising edge of an attack window.
  useEffect(() => {
    if (!attackAlertActive) return
    const count = stats?.attack_count ?? 0
    if (alertsEnabledRef.current) beep()
    if ('Notification' in window && Notification.permission === 'granted') {
      try {
        new Notification('IoT Dashboard — attack detected', {
          body: `${count.toLocaleString()} threat packet(s) in the live window`,
          tag: 'iot-attack',
        })
      } catch { /* notifications unavailable */ }
    }
    startTitleFlash()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attackAlertActive])

  function toggleAlerts() {
    const next = !alertsEnabled
    setAlertsEnabled(next)
    try { localStorage.setItem('iot-alerts', next ? '1' : '0') } catch { /* ignore */ }
    if (next) {
      primeAudio()   // unlock audio under this click gesture
      if ('Notification' in window && Notification.permission === 'default') {
        Notification.requestPermission().catch(() => {})
      }
    }
  }

  // ── Stats polling (fallback when SSE is not delivering) ─────────────────────
  useEffect(() => {
    let alive = true
    async function load() {
      if (sseConnectedRef.current) return // SSE is pushing stats; don't double-fetch
      try {
        const s = await fetchStats()
        if (alive) applyStats(s)
      } catch { /* broker may not be ready yet */ }
    }
    load()
    const id = setInterval(load, pollMs)
    return () => { alive = false; clearInterval(id) }
  }, [pollMs, applyStats])

  // ── Packet polling (always active) ─────────────────────────────────────────
  // Effective time bounds: a 2s-window pivot (filters.from_ns/to_ns) wins; else
  // the historical range applies; else unbounded (live).
  const loadPackets = useCallback(async () => {
    setPacketsLoading(true)
    try {
      const eff: Filters = {
        ...filters,
        from_ns: filters.from_ns || (histRange?.fromNs ?? ''),
        to_ns: filters.to_ns || (histRange?.toNs ?? ''),
      }
      const data = await fetchPackets(eff, PAGE_SIZE, offset)
      setPackets(data)
      freshRef.current.packets = Date.now()
    } catch { /* swallow */ } finally {
      setPacketsLoading(false)
    }
  }, [filters, offset, histRange])

  useEffect(() => {
    loadPackets()
    const id = setInterval(loadPackets, pollMs)
    return () => clearInterval(id)
  }, [loadPackets, pollMs])

  // ── Classification stats polling (always active) ───────────────────────────
  useEffect(() => {
    let alive = true
    async function load() {
      try {
        const s = await fetchClassificationStats()
        if (alive) setClsStats(s)
      } catch { /* classifier may not be running */ }
    }
    load()
    const id = setInterval(load, pollMs)
    return () => { alive = false; clearInterval(id) }
  }, [pollMs])

  // ── Classification table polling (always active) ───────────────────────────
  const loadClassifications = useCallback(async () => {
    setClsLoading(true)
    try {
      const data = await fetchClassifications(
        PAGE_SIZE, clsOffset, clsLabelFilter || undefined,
        histRange?.fromNs, histRange?.toNs,
      )
      setCls(data)
      freshRef.current.cls = Date.now()
    } catch { /* swallow */ } finally {
      setClsLoading(false)
    }
  }, [clsOffset, clsLabelFilter, histRange])

  useEffect(() => {
    loadClassifications()
    const id = setInterval(loadClassifications, pollMs)
    return () => clearInterval(id)
  }, [loadClassifications, pollMs])

  // ── Live push (SSE) ─────────────────────────────────────────────────────────
  // One server-side feed pushes stats ~1s so an attack surfaces near-instantly;
  // the interval polls above stay as a fallback. Refs keep the loaders current
  // without re-subscribing the stream on every filter change.
  const loadPacketsRef = useRef(loadPackets)
  const loadClassificationsRef = useRef(loadClassifications)
  const histActiveRef = useRef(histRange != null)
  useEffect(() => { loadPacketsRef.current = loadPackets }, [loadPackets])
  useEffect(() => { loadClassificationsRef.current = loadClassifications }, [loadClassifications])
  useEffect(() => { histActiveRef.current = histRange != null }, [histRange])

  useEffect(() => {
    if (typeof EventSource === 'undefined') return
    let lastSig = ''
    let lastRefresh = 0
    let es: EventSource
    try { es = new EventSource('/api/events') } catch { return }
    es.onopen = () => { sseConnectedRef.current = true; setSseConnected(true) }
    es.addEventListener('stats', ev => {
      try {
        const s: StatsResponse = JSON.parse((ev as MessageEvent).data)
        applyStats(s)
        // Promptly refresh the tables when something changed — throttled, and
        // never while a historical range is pinned (don't disturb a past view).
        const sig = `${s.attack_count}|${s.dropped_count}|${s.latest_timestamp_ns}`
        const now = Date.now()
        if (sig !== lastSig && now - lastRefresh > 1500 && !histActiveRef.current) {
          lastSig = sig
          lastRefresh = now
          loadPacketsRef.current()
          loadClassificationsRef.current()
        }
      } catch { /* ignore malformed event */ }
    })
    es.onerror = () => { sseConnectedRef.current = false; setSseConnected(false) }
    return () => { es.close(); sseConnectedRef.current = false }
  }, [applyStats])

  // ── Cross-quadrant handlers ────────────────────────────────────────────────

  function handleFiltersChange(f: Filters) {
    setFilters(f)
    setOffset(0)
  }

  const handleHighlightNodes = useCallback((nodeIds: string[]) => {
    setHighlightedNodes(nodeIds)
  }, [])

  // Q3 row click → open the detail drawer for that window.
  const handleOpenDetail = useCallback((c: Classification) => setDetailWindow(c), [])

  // The drawer's "Filter packet table" button pivots Q2 to the window's packets
  // so the operator can keep inspecting the traffic after closing the drawer.
  const handleFocusWindow = useCallback((startNs: number, endNs: number) => {
    setFilters({ ...DEFAULT_FILTERS, from_ns: String(startNs), to_ns: String(endNs) })
    setOffset(0)
  }, [])

  const handleClearScrollTarget = useCallback(() => {
    setScrollToClassificationId(null)
  }, [])

  const handleDiagramNodeClick = useCallback((nodeId: string) => {
    if (nodeId.startsWith('sensor-')) {
      const deviceId = nodeId.replace('sensor-', '')
      // Toggle: if already filtering for this device, clear
      if (filters.device_id === deviceId) {
        setFilters(DEFAULT_FILTERS)
      } else {
        setFilters({ ...DEFAULT_FILTERS, device_id: deviceId })
      }
      setOffset(0)
    } else if (nodeId === 'gateway' || nodeId === 'attack') {
      if (filters.label === 'CoAP Amplification') {
        setFilters(DEFAULT_FILTERS)
      } else {
        setFilters({ ...DEFAULT_FILTERS, label: 'CoAP Amplification' })
      }
      setOffset(0)
    }
    // Other nodes: no filter action
  }, [filters.device_id, filters.label])

  // ── Derived values ─────────────────────────────────────────────────────────
  // Liveness: a source is fresh only if it succeeded within ~3 poll cycles.
  // The 2s clock tick (above) keeps this re-evaluating while polls fail, so the
  // header flips to OFFLINE and each quadrant shows STALE instead of latching on
  // a frozen snapshot the operator might act on.
  const STALE_MS = Math.max(15_000, pollMs * 3)
  const fresh = (t: number) => t !== 0 && clock - t < STALE_MS
  const statsOnline = fresh(freshRef.current.stats)
  const stale = {
    q1: !fresh(freshRef.current.stats),
    q2: !fresh(freshRef.current.packets),
    q3: !fresh(freshRef.current.cls),
  }
  const underThreat = (stats?.attack_count ?? 0) > 0
  const ppsRamping = isRamping(ppsHistory)

  const windowFilterActive = !!(filters.from_ns || filters.to_ns)
  const otherFilterActive = !!(filters.label || filters.device_id || filters.ip_src || filters.ip_dst || filters.coap_code || filters.is_dropped)

  // CSV-export links carry the current filters + effective time window so the
  // download matches exactly what the operator is looking at.
  const pktCsvHref = csvHref('/packets.csv', {
    ...filters,
    from_ns: filters.from_ns || (histRange?.fromNs ?? ''),
    to_ns: filters.to_ns || (histRange?.toNs ?? ''),
  })
  const clsCsvHref = csvHref('/classifications.csv', {
    label: clsLabelFilter,
    from_ns: histRange?.fromNs ?? '',
    to_ns: histRange?.toNs ?? '',
  })

  // q1 (architecture) + q2 (live packets) carry the threat signals: a persistent
  // red left spine while an attack is live, and a one-shot sonar bloom on the
  // 0 -> positive edge.
  const q1Class = `quadrant q1${underThreat ? ' threat' : ''}${attackAlertActive ? ' sonar' : ''}`
  const q2Class = `quadrant q2${underThreat ? ' threat' : ''}${attackAlertActive ? ' sonar' : ''}`

  return (
    <div className="app">
      {/* ── Header (40px) ──────────────────────────────────────────────────── */}
      <header className="app-header-compact">
        <div className="header-left">
          <div className="header-logo">
            <svg viewBox="0 0 24 24" fill="none" stroke="#0a0b0d" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
          </div>
          <h1>IoT Traffic Dashboard</h1>
          <span className="header-subtitle">CoAP &middot; MQTT &middot; TimescaleDB</span>
        </div>
        <div className="header-right">
          <div className={`header-status${statsOnline ? '' : ' offline'}`}>
            <span className={`status-dot${statsOnline ? '' : ' offline'}`} />
            <span className="status-text">{statsOnline ? (sseConnected ? 'LIVE' : 'ONLINE') : 'OFFLINE'}</span>
          </div>
          {histRange && (
            <span className="hist-chip" title="Tables are scoped to a past time window — not live">
              HIST {histRange.preset}
            </span>
          )}
          <div className="header-stat-group" title="Forwarded (non-dropped) packets stored. Dropped packets are counted separately.">
            <span className="header-stat-label">Forwarded</span>
            <span className="header-stat-value">{stats?.total_packets?.toLocaleString() ?? '\u2014'}</span>
          </div>
          <div className="header-stat-group">
            <span className="header-stat-label">Pkt/s</span>
            <span className="header-stat-value pps-row">
              {stats?.packets_per_second?.toFixed(1) ?? '\u2014'}
              <Sparkline values={ppsHistory} ramping={ppsRamping} />
            </span>
          </div>
          {underThreat && (
            <div
              className="header-stat-group"
              title="CoAP Amplification packets (gateway-labelled). MQTT DoS is detected per-window in the LLM Classifications panel, not here."
            >
              <span className="header-stat-label" style={{ color: 'var(--color-attack)' }}>CoAP Atk</span>
              <span className="header-stat-value" style={{ color: 'var(--color-attack)' }}>
                {stats!.attack_count.toLocaleString()}
              </span>
            </div>
          )}
          {(stats?.dropped_count ?? 0) > 0 && (
            <div className="header-stat-group">
              <span className="header-stat-label" style={{ color: 'var(--color-warning)' }}>Dropped</span>
              <span className="header-stat-value" style={{ color: 'var(--color-warning)' }}>
                {stats!.dropped_count.toLocaleString()}
              </span>
            </div>
          )}
          <span className={`caret${attackAlertActive ? ' caret-alert' : ''}`} aria-hidden="true">_</span>
          <button
            type="button"
            className={`alert-toggle${alertsEnabled ? ' on' : ''}`}
            onClick={toggleAlerts}
            aria-pressed={alertsEnabled}
            title={alertsEnabled ? 'Attack alerts ON — sound + desktop notification' : 'Enable attack alerts (sound + desktop notification)'}
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
              <path d="M13.73 21a2 2 0 0 1-3.46 0" />
              {!alertsEnabled && <path d="M3 3 L21 21" />}
            </svg>
          </button>
          <select
            className={`poll-select range-select${histRange ? ' active' : ''}`}
            value={histRange?.preset ?? ''}
            title="Scope packets + classifications to a past time window"
            onChange={e => {
              setHistRange(makeRange(e.target.value))
              setOffset(0)
              setClsOffset(0)
            }}
          >
            <option value="">Live</option>
            <option value="15m">Last 15m</option>
            <option value="1h">Last 1h</option>
            <option value="6h">Last 6h</option>
            <option value="24h">Last 24h</option>
          </select>
          <select
            className="poll-select"
            value={pollMs}
            onChange={e => setPollMs(Number(e.target.value))}
          >
            <option value={2000}>2s poll</option>
            <option value={5000}>5s poll</option>
            <option value={10000}>10s poll</option>
          </select>
        </div>
      </header>

      {/* ── 4-Quadrant Grid ────────────────────────────────────────────────── */}
      <div className="quadrant-grid">
        {/* Q1: System Architecture (top-left) */}
        <section className={q1Class}>
          <div className="quadrant-header">
            <span>System Architecture</span>
            {stale.q1 && <span className="stale-badge" title="No fresh data — backend may be unreachable">STALE</span>}
          </div>
          <div className="quadrant-content">
            <ArchitectureDiagram
              stats={stats}
              clsStats={clsStats}
              enforcedMitigations={[]}
              recentPackets={packets?.packets?.slice(0, 10) ?? []}
              highlightedNodes={highlightedNodes}
              onNodeClick={handleDiagramNodeClick}
            />
          </div>
        </section>

        {/* Q2: Live Packets (top-right) */}
        <section className={q2Class}>
          <div className="quadrant-header">
            <span>Live Packets</span>
            {stale.q2 && <span className="stale-badge" title="No fresh packet data">STALE</span>}
            <span className="quadrant-header-stats">
              {windowFilterActive
                ? <><span style={{ color: 'var(--color-accent)' }}>2s window</span> &middot; {packets?.total?.toLocaleString() ?? 0} matches</>
                : histRange
                ? <><span style={{ color: 'var(--color-warning)' }}>{histRange.preset} range</span> &middot; {packets?.total?.toLocaleString() ?? 0} matches</>
                : otherFilterActive
                ? <>filtered &middot; {packets?.total?.toLocaleString() ?? 0} matches</>
                : <>{(stats?.attack_count ?? 0) > 0
                    ? <><span style={{ color: 'var(--color-benign)' }}>{stats?.benign_count?.toLocaleString() ?? 0} benign</span> &middot; <span style={{ color: 'var(--color-attack)' }}>{stats?.attack_count?.toLocaleString()} attack</span></>
                    : <>{stats?.benign_count?.toLocaleString() ?? '\u2014'} benign</>
                  }</>
              }
            </span>
          </div>
          <div className="quadrant-content">
            <PacketTable
              data={packets}
              filters={filters}
              offset={offset}
              loading={packetsLoading}
              onFiltersChange={handleFiltersChange}
              onOffsetChange={setOffset}
              csvHref={pktCsvHref}
            />
          </div>
        </section>

        {/* Q3: LLM Classifications (bottom-left) */}
        <section className="quadrant q3">
          <div className="quadrant-header">
            <span>LLM Classifications</span>
            {stale.q3 && <span className="stale-badge" title="No fresh classification data">STALE</span>}
            <span
              className="quadrant-header-stats"
              title="Windows classified \u00b7 % where the LLM label matches the gateway majority label (only among windows that have a gateway label) \u00b7 average classification latency"
            >
              {histRange && <><span style={{ color: 'var(--color-warning)' }}>{histRange.preset} range</span> &middot; </>}
              {clsStats?.total_windows ?? 0} windows &middot; {clsStats?.agreement_rate?.toFixed(0) ?? '\u2014'}% agree w/ gateway &middot; {Math.round(clsStats?.avg_latency_ms ?? 0)}ms avg
            </span>
          </div>
          <div className="quadrant-content">
            <ClassificationTable
              data={cls}
              offset={clsOffset}
              loading={clsLoading}
              labelFilter={clsLabelFilter}
              onLabelFilterChange={setClsLabelFilter}
              onOffsetChange={setClsOffset}
              scrollToId={scrollToClassificationId}
              onClearScrollTarget={handleClearScrollTarget}
              onHoverClassification={handleHighlightNodes}
              onOpenDetail={handleOpenDetail}
              csvHref={clsCsvHref}
            />
          </div>
        </section>

        {/* Q4: Enforcement boundary (bottom-right) */}
        <section className="quadrant q4">
          <div className="quadrant-header">
            <span>Mitigation Boundary</span>
          </div>
          <div className="quadrant-content">
            <div className="empty-state nominal">
              <span className="empty-glyph">✓</span>
              Gateway enforcement is available over the MQTT control topic. The public dashboard
              exposes monitoring only; operator mutation endpoints are intentionally disabled.
            </div>
          </div>
        </section>
      </div>

      <ClassificationDetail
        window={detailWindow}
        onClose={() => setDetailWindow(null)}
        onFilterPackets={handleFocusWindow}
      />
    </div>
  )
}

/* ── pkt/s sparkline ──────────────────────────────────────────────────────── */

function median(xs: number[]): number {
  if (xs.length === 0) return 0
  const s = [...xs].sort((a, b) => a - b)
  const m = Math.floor(s.length / 2)
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2
}

// A ramp is the earliest pre-classification signal of a flooding attack:
// the latest sample well above the recent baseline.
function isRamping(vals: number[]): boolean {
  if (vals.length < 5) return false
  const recent = vals[vals.length - 1]
  const baseline = median(vals.slice(0, -2))
  return baseline > 0 && recent > baseline * 1.8
}

function Sparkline({ values, ramping }: { values: number[]; ramping: boolean }) {
  const W = 48, H = 14
  if (values.length < 2) return <svg className="sparkline" width={W} height={H} aria-hidden="true" />

  const max = Math.max(...values)
  const min = Math.min(...values)
  const range = max - min || 1
  const n = values.length
  const px = (i: number) => (i / (n - 1)) * (W - 3) + 1.5
  const py = (v: number) => H - 1.5 - ((v - min) / range) * (H - 3)
  const pts = values.map((v, i) => `${px(i).toFixed(1)},${py(v).toFixed(1)}`).join(' ')
  const color = ramping ? 'var(--color-warning)' : 'var(--color-neutral)'

  return (
    <svg
      className="sparkline"
      width={W} height={H}
      viewBox={`0 0 ${W} ${H}`}
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <polyline points={pts} fill="none" stroke={color} strokeWidth={1} strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={px(n - 1)} cy={py(values[n - 1])} r={1.5} fill={color} />
    </svg>
  )
}
