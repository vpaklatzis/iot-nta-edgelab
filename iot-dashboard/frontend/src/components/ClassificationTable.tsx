import { useEffect, useRef, useState } from 'react'
import { affectedOf, matchState, parseExplanation, semanticOf } from '../classify'
import { fmtEpochNs } from '../format'
import type { Classification, ClassificationListResponse } from '../types'

const PAGE_SIZE = 50

interface Props {
  data: ClassificationListResponse | null
  offset: number
  loading: boolean
  labelFilter: string
  onLabelFilterChange: (v: string) => void
  onOffsetChange: (o: number) => void
  scrollToId: number | null
  onClearScrollTarget: () => void
  onHoverClassification: (nodeIds: string[]) => void
  onOpenDetail: (c: Classification) => void
  csvHref: string
}

export function ClassificationTable({
  data,
  offset,
  loading,
  labelFilter,
  onLabelFilterChange,
  onOffsetChange,
  scrollToId,
  onClearScrollTarget,
  onHoverClassification,
  onOpenDetail,
  csvHref,
}: Props) {
  const total = data?.total ?? 0
  const rows = data?.classifications ?? []
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1

  const tableRef = useRef<HTMLTableSectionElement>(null)
  const [notFoundWindow, setNotFoundWindow] = useState<number | null>(null)

  // Scroll-to logic for cross-quadrant linking (Q4 → Q3). App resets this table
  // to page 1 (unfiltered) when a window link is clicked, so the target — almost
  // always a recent window — lands here after the refetch. We poll the DOM for a
  // few seconds to ride out that async (re)fetch, then surface a hint if the
  // window is genuinely not among the loaded windows, instead of failing silently.
  useEffect(() => {
    if (scrollToId == null) return
    let cancelled = false
    let tries = 0
    let timer: number | undefined

    const attempt = () => {
      if (cancelled) return
      const row = tableRef.current?.querySelector(`tr[data-id="${scrollToId}"]`) as HTMLElement | null
      if (row) {
        row.scrollIntoView({ behavior: 'smooth', block: 'center' })
        row.classList.add('row-scroll-target')
        window.setTimeout(() => row.classList.remove('row-scroll-target'), 2400)
        setNotFoundWindow(null)
        onClearScrollTarget()
        return
      }
      tries++
      if (tries < 9) {            // ~50ms + 8×350ms ≈ 2.9s — covers a page refetch
        timer = window.setTimeout(attempt, 350)
      } else {
        setNotFoundWindow(scrollToId)
        window.setTimeout(() => setNotFoundWindow(null), 4000)
        onClearScrollTarget()
      }
    }
    timer = window.setTimeout(attempt, 50)
    return () => { cancelled = true; if (timer) clearTimeout(timer) }
  }, [scrollToId, onClearScrollTarget])

  return (
    <section className="table-section">
      <div className="filter-bar">
        <select
          className="filter-input"
          style={{ minWidth: 100, flex: 'none' }}
          value={labelFilter}
          onChange={e => { onLabelFilterChange(e.target.value); onOffsetChange(0) }}
        >
          <option value="">All labels</option>
          <option value="Benign">Benign</option>
          <option value="CoAP Amplification">CoAP Amplification</option>
          <option value="MQTT DoS">MQTT DoS</option>
          <option value="MQTT Malformed Data">MQTT Malformed Data</option>
          <option value="TCP Scan">TCP Scan</option>
          <option value="Telnet Brute Force">Telnet Brute Force</option>
          <option value="Other">Other</option>
        </select>
        <a className="csv-link" href={csvHref} title="Download the current classification view as CSV">CSV ↓</a>
      </div>

      <div className="table-meta">
        {loading ? (
          <span>Loading...</span>
        ) : (
          <span>
            {total.toLocaleString()} window{total !== 1 ? 's' : ''} &mdash; page {currentPage}/{totalPages}
          </span>
        )}
        {notFoundWindow != null && (
          <span className="seek-miss">&#8856; Window #{notFoundWindow} not in the latest windows</span>
        )}
      </div>

      <div className="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Window Start</th>
              <th>Pkts</th>
              <th>LLM Label</th>
              <th>Heuristic</th>
              <th>Match</th>
              <th>Conf</th>
              <th>Affected</th>
              <th>Explanation</th>
              <th>Latency</th>
            </tr>
          </thead>
          <tbody ref={tableRef}>
            {rows.length === 0 && !loading && (
              <tr>
                <td colSpan={9}>
                  <div className="empty-state">
                    <span className="empty-glyph">◴</span>
                    Awaiting first classification window
                  </div>
                </td>
              </tr>
            )}
            {rows.map(c => (
              <ClassificationRow
                key={c.id}
                row={c}
                onHover={onHoverClassification}
                onOpenDetail={onOpenDetail}
              />
            ))}
          </tbody>
        </table>
      </div>

      <div className="pagination">
        <button
          className="btn-page"
          disabled={offset === 0}
          onClick={() => onOffsetChange(Math.max(0, offset - PAGE_SIZE))}
        >
          Prev
        </button>
        <span>{currentPage}/{totalPages}</span>
        <button
          className="btn-page"
          disabled={offset + PAGE_SIZE >= total}
          onClick={() => onOffsetChange(offset + PAGE_SIZE)}
        >
          Next
        </button>
      </div>
    </section>
  )
}

/* ── Helpers ───────────────────────────────────────────────────────────────── */

function parseConfidence(raw: string | null): number | null {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw)
    if (typeof parsed.Confidence === 'number') return parsed.Confidence
  } catch { /* truncated JSON */ }
  const m = raw.match(/"Confidence"\s*:\s*([0-9]*\.?[0-9]+)/)
  return m ? parseFloat(m[1]) : null
}

function confidenceColor(conf: number, isAttack: boolean): string {
  if (conf >= 0.90) return isAttack ? 'var(--color-attack)' : 'var(--color-benign)'
  if (conf >= 0.75) return 'var(--color-warning)'
  return 'var(--color-neutral)'
}

/* ── Row ───────────────────────────────────────────────────────────────────── */

function ClassificationRow({
  row: c,
  onHover,
  onOpenDetail,
}: {
  row: Classification
  onHover: (nodeIds: string[]) => void
  onOpenDetail: (c: Classification) => void
}) {
  const llmSemantic = semanticOf(c.llm_label)
  const heuristicSemantic = semanticOf(c.heuristic_label)
  const ms = matchState(c.llm_label, c.heuristic_label)
  const affected = affectedOf(c.llm_label)
  const explanation = parseExplanation(c.raw_response)
  // Prefer a Confidence emitted in the model output; fall back to the stored score (currently a
  // fixed 0.85 placeholder, since combined8 emits no per-window confidence).
  const confidence = parseConfidence(c.raw_response) ?? c.confidence

  const isAttack = llmSemantic === 'attack'
  const ts = fmtEpochNs(c.window_start_ns)
  const hoverNodes = isAttack ? ['gateway', 'attack'] : ['sensor-temperature', 'sensor-humidity', 'sensor-pressure', 'sensor-motion']
  const confColor = confidence != null ? confidenceColor(confidence, isAttack) : undefined

  return (
    <tr
      data-id={c.id}
      className={`spine-${llmSemantic} row-clickable`}
      title="Open classification details"
      onClick={() => onOpenDetail(c)}
      onMouseEnter={() => onHover(hoverNodes)}
      onMouseLeave={() => onHover([])}
    >
      <td className="mono meta">{ts}</td>
      <td className="mono">{c.packet_count}</td>
      <td>
        <span className="label-badge" style={{ ['--badge-color' as string]: `var(--color-${llmSemantic})` }}>
          {c.llm_label}
        </span>
      </td>
      <td>
        {c.heuristic_label ? (
          <span className="label-badge" style={{ ['--badge-color' as string]: `var(--color-${heuristicSemantic})` }}>
            {c.heuristic_label}
          </span>
        ) : <span className="meta">\u2014</span>}
      </td>
      <td>
        {ms === 'none' ? (
          <span className="match-indicator match-na" title="No gateway label for this window \u2014 nothing to compare">\u2013</span>
        ) : (
          <span className={`match-indicator ${ms === 'agree' ? 'match-yes' : 'match-no'}`} title={ms === 'agree' ? 'LLM agrees with the gateway label' : 'LLM disagrees with the gateway label'}>
            {ms === 'agree' ? '=' : '\u2260'}
          </span>
        )}
      </td>
      <td>
        {confidence != null ? (
          <span className="confidence" style={{ color: confColor }}>
            <span className="conf-value">{(confidence * 100).toFixed(0)}%</span>
            <span className="conf-meter"><span style={{ width: `${Math.round(confidence * 100)}%` }} /></span>
          </span>
        ) : <span className="meta">\u2014</span>}
      </td>
      <td>
        <span className="affected-component">
          <span className="affected-dot" style={{ background: `var(--color-${affected.semantic})` }} />
          {affected.text}
        </span>
      </td>
      <td title={explanation} className="explanation-cell">
        {explanation}
      </td>
      <td className="mono meta">{c.latency_ms != null ? `${c.latency_ms}ms` : '\u2014'}</td>
    </tr>
  )
}
