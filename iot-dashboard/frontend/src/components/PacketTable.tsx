import { useEffect, useMemo, useRef, useState } from 'react'
import { fmtEpochNs } from '../format'
import { semanticOf, type Semantic } from '../classify'
import type { Filters, Packet, PacketListResponse } from '../types'

const PAGE_SIZE = 25

interface Props {
  data: PacketListResponse | null
  filters: Filters
  offset: number
  loading: boolean
  onFiltersChange: (f: Filters) => void
  onOffsetChange: (o: number) => void
  csvHref: string
}

export function PacketTable({
  data,
  filters,
  offset,
  loading,
  onFiltersChange,
  onOffsetChange,
  csvHref,
}: Props) {
  const total = data?.total ?? 0
  const packets = data?.packets ?? []
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1

  // Expand the advanced filters up-front if a deep link arrived with any set.
  const [filtersExpanded, setFiltersExpanded] = useState(
    () => Boolean(filters.ip_src || filters.ip_dst || filters.device_id || filters.coap_code),
  )

  // Flash only genuinely new packets — those whose id was absent from the
  // previous non-empty snapshot. prevIdsRef holds the ids from the last
  // committed render (null until the first batch loads) so neither the initial
  // load nor a same-data poll re-flashes every row.
  const prevIdsRef = useRef<Set<number> | null>(null)
  const newIds = useMemo(() => {
    const prev = prevIdsRef.current
    if (prev === null) return new Set<number>()
    const fresh = new Set<number>()
    for (const p of packets) if (!prev.has(p.id)) fresh.add(p.id)
    return fresh
  }, [packets])

  useEffect(() => {
    if (packets.length > 0 || prevIdsRef.current !== null) {
      prevIdsRef.current = new Set(packets.map(p => p.id))
    }
  }, [packets])

  function setFilter(key: keyof Filters, value: string) {
    onFiltersChange({ ...filters, [key]: value })
    onOffsetChange(0)
  }

  const hasActiveFilters = filters.label || filters.ip_src || filters.ip_dst || filters.device_id || filters.coap_code || filters.is_dropped

  return (
    <section className="table-section">
      <div className="filter-bar">
        <select
          className="filter-input"
          style={{ minWidth: 100, flex: 'none' }}
          value={filters.label}
          onChange={e => setFilter('label', e.target.value)}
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

        <select
          className="filter-input"
          style={{ minWidth: 90, flex: 'none' }}
          value={filters.is_dropped}
          onChange={e => setFilter('is_dropped', e.target.value)}
        >
          <option value="">All packets</option>
          <option value="false">Forwarded</option>
          <option value="true">Dropped</option>
        </select>

        <button
          className="btn-filter-toggle"
          onClick={() => setFiltersExpanded(!filtersExpanded)}
        >
          {filtersExpanded ? 'Less' : 'Filters'}
          {hasActiveFilters && !filtersExpanded ? ' *' : ''}
        </button>

        {(filters.from_ns || filters.to_ns) && (
          <span className="window-filter-pill" title="Showing only packets inside the selected 2-second classification window">
            2s window
            <button
              type="button"
              aria-label="Clear window filter"
              onClick={() => { onFiltersChange({ ...filters, from_ns: '', to_ns: '' }); onOffsetChange(0) }}
            >
              ✕
            </button>
          </span>
        )}

        <a className="csv-link" href={csvHref} title="Download the current packet view as CSV">CSV ↓</a>

        {filtersExpanded && (
          <>
            <FilterInput placeholder="Source IP" value={filters.ip_src} onChange={v => setFilter('ip_src', v)} />
            <FilterInput placeholder="Dest IP" value={filters.ip_dst} onChange={v => setFilter('ip_dst', v)} />
            <FilterInput placeholder="Device" value={filters.device_id} onChange={v => setFilter('device_id', v)} />
            <FilterInput placeholder="CoAP code" value={filters.coap_code} onChange={v => setFilter('coap_code', v)} />
            <button
              className="btn-clear"
              onClick={() => {
                onFiltersChange({
                  label: '', ip_src: '', ip_dst: '',
                  device_id: '', coap_code: '', from_ns: '', to_ns: '',
                  is_dropped: '',
                })
                onOffsetChange(0)
              }}
            >
              Clear
            </button>
          </>
        )}
      </div>

      <div className="table-meta">
        {loading ? (
          <span>Loading...</span>
        ) : (
          <span>
            {total.toLocaleString()} packet{total !== 1 ? 's' : ''} &mdash; page {currentPage}/{totalPages}
          </span>
        )}
      </div>

      <div className="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Label</th>
              <th>IP Src</th>
              <th>IP Dst</th>
              <th>CoAP Type</th>
              <th>Code</th>
              <th>URI Path</th>
              <th>Len</th>
            </tr>
          </thead>
          <tbody>
            {packets.length === 0 && !loading && (
              <tr>
                <td colSpan={8}>
                  <div className="empty-state">
                    <span className="empty-glyph">⌁</span>
                    No packets in window
                  </div>
                </td>
              </tr>
            )}
            {packets.map(p => (
              <PacketRow key={p.id} packet={p} isNew={newIds.has(p.id)} />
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

function PacketRow({ packet: p, isNew }: { packet: Packet; isNew: boolean }) {
  const ts = fmtEpochNs(p.timestamp_ns)
  const isDropped = p.is_dropped === true

  // Dropped is the salient state; otherwise the packet's label drives the spine.
  const semantic: Semantic | 'warning' = isDropped ? 'warning' : semanticOf(p.label)
  const badgeSemantic = semanticOf(p.label)

  const rowClass = [
    `spine-${semantic}`,
    isNew ? 'row-new' : '',
    isDropped ? 'row-dropped' : '',
  ].filter(Boolean).join(' ')

  return (
    <tr className={rowClass}>
      <td className="mono meta" title={p.timestamp_human}>{ts}</td>
      <td>
        <span className="label-badge" style={{ ['--badge-color' as string]: `var(--color-${badgeSemantic})` }}>
          {p.label ?? '\u2014'}
        </span>
        {isDropped && <span className="dropped-badge">{'\u232b'} DROPPED</span>}
      </td>
      <td className="mono">{p.ip_src ?? '\u2014'}</td>
      <td className="mono">{p.ip_dst ?? '\u2014'}</td>
      <td>{p.coap_type_name ?? '\u2014'}</td>
      <td className="mono">{p.coap_code ?? '\u2014'}</td>
      <td className="mono" title={p.coap_uri_path ?? undefined}>{p.coap_uri_path || '\u2014'}</td>
      <td>{p.frame_len ?? '\u2014'}</td>
    </tr>
  )
}

function FilterInput({
  placeholder,
  value,
  onChange,
}: {
  placeholder: string
  value: string
  onChange: (v: string) => void
}) {
  return (
    <input
      className="filter-input"
      type="text"
      placeholder={placeholder}
      value={value}
      onChange={e => onChange(e.target.value)}
    />
  )
}
