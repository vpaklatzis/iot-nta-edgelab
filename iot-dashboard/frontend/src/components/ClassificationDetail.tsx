import { useEffect, useState } from 'react'
import { fetchPackets } from '../api'
import { affectedOf, matchState, parseExplanation, semanticOf } from '../classify'
import { fmtEpochNs } from '../format'
import type { Classification, Packet } from '../types'

const PACKET_CAP = 250

interface Props {
  window: Classification | null
  onClose: () => void
  onFilterPackets: (startNs: number, endNs: number) => void
}

const MATCH_TEXT: Record<string, string> = {
  agree: '= agrees with gateway',
  disagree: '≠ disagrees with gateway',
  none: '– no gateway label to compare',
}

export function ClassificationDetail({ window: win, onClose, onFilterPackets }: Props) {
  const [packets, setPackets] = useState<Packet[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(false)

  // Close on Escape.
  useEffect(() => {
    if (!win) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [win, onClose])

  // Fetch the window's packets (full detail) whenever the drawer opens.
  useEffect(() => {
    if (!win) return
    let alive = true
    setLoading(true)
    setPackets([])
    fetchPackets(
      { from_ns: String(win.window_start_ns), to_ns: String(win.window_end_ns) },
      PACKET_CAP, 0,
    )
      .then(data => { if (alive) { setPackets(data.packets); setTotal(data.total) } })
      .catch(() => { if (alive) { setPackets([]); setTotal(0) } })
      .finally(() => { if (alive) setLoading(false) })
    return () => { alive = false }
  }, [win])

  if (!win) return null

  const llmSemantic = semanticOf(win.llm_label)
  const ms = matchState(win.llm_label, win.heuristic_label)
  const affected = affectedOf(win.llm_label)
  const explanation = parseExplanation(win.raw_response)

  return (
    <>
      <div className="detail-scrim" onClick={onClose} />
      <aside className="detail-drawer" role="dialog" aria-label={`Classification window ${win.id}`}>
        <div className="detail-header">
          <span className="detail-title">Window #{win.id}</span>
          <button className="detail-close" onClick={onClose} aria-label="Close detail">✕</button>
        </div>

        <div className="detail-body">
          {/* ── Classification ──────────────────────────────────────────── */}
          <section className="detail-section">
            <div className="detail-section-title">Classification</div>

            <div className="detail-label-row">
              <span className="label-badge" style={{ ['--badge-color' as string]: `var(--color-${llmSemantic})` }}>
                {win.llm_label}
              </span>
              <span className={`match-indicator ${ms === 'agree' ? 'match-yes' : ms === 'disagree' ? 'match-no' : 'match-na'}`}>
                {ms === 'agree' ? '=' : ms === 'disagree' ? '≠' : '–'}
              </span>
              <span className="affected-component">
                <span className="affected-dot" style={{ background: `var(--color-${affected.semantic})` }} />
                {affected.text}
              </span>
            </div>

            <dl className="detail-kv">
              <dt>Window</dt><dd className="mono">{fmtEpochNs(win.window_start_ns)} → {fmtEpochNs(win.window_end_ns)}</dd>
              <dt>Packets</dt><dd className="mono">{win.packet_count.toLocaleString()}</dd>
              <dt>Gateway label</dt><dd>{win.heuristic_label
                ? <span className="label-badge" style={{ ['--badge-color' as string]: `var(--color-${semanticOf(win.heuristic_label)})` }}>{win.heuristic_label}</span>
                : <span className="meta">{MATCH_TEXT.none}</span>}</dd>
              <dt>Match</dt><dd className="meta">{MATCH_TEXT[ms]}</dd>
              <dt>Model</dt><dd className="mono">{win.model_name}</dd>
              <dt>Latency</dt><dd className="mono">{win.latency_ms != null ? `${win.latency_ms} ms` : '—'}</dd>
              <dt>Confidence</dt><dd className="mono">{(win.confidence * 100).toFixed(0)}%<span className="meta"> (placeholder — model emits no score)</span></dd>
            </dl>
          </section>

          {/* ── Explanation ─────────────────────────────────────────────── */}
          <section className="detail-section">
            <div className="detail-section-title">LLM explanation</div>
            <p className="detail-explanation">{explanation}</p>
            {win.raw_response && (
              <details className="detail-raw">
                <summary>Raw model response</summary>
                <pre>{win.raw_response}</pre>
              </details>
            )}
          </section>

          {/* ── Packets in window ───────────────────────────────────────── */}
          <section className="detail-section">
            <div className="detail-section-title">
              Packets in window {loading ? '' : `(${total.toLocaleString()})`}
              <button
                className="btn-filter-window"
                title="Filter the Live Packets table to this window"
                onClick={() => { onFilterPackets(win.window_start_ns, win.window_end_ns); onClose() }}
              >
                Filter packet table ⧉
              </button>
            </div>

            {loading ? (
              <div className="detail-empty">Loading packets…</div>
            ) : packets.length === 0 ? (
              <div className="detail-empty">No packets stored for this window.</div>
            ) : (
              <div className="detail-packets">
                {packets.map(p => <PacketDetail key={p.id} packet={p} />)}
                {total > packets.length && (
                  <div className="detail-cap-note">Showing first {packets.length.toLocaleString()} of {total.toLocaleString()} packets.</div>
                )}
              </div>
            )}
          </section>
        </div>
      </aside>
    </>
  )
}

/* ── Per-packet expandable row ─────────────────────────────────────────────── */

function PacketDetail({ packet: p }: { packet: Packet }) {
  const [open, setOpen] = useState(false)
  const semantic = p.is_dropped ? 'warning' : semanticOf(p.label)
  const ts = fmtEpochNs(p.timestamp_ns).replace(' UTC', '')

  return (
    <div className={`pkt spine-${semantic}`}>
      <button className="pkt-summary" onClick={() => setOpen(o => !o)} aria-expanded={open}>
        <span className="pkt-caret">{open ? '▾' : '▸'}</span>
        <span className="mono meta">{ts.slice(11)}</span>
        <span className="mono">{p.ip_src ?? '—'} → {p.ip_dst ?? '—'}</span>
        <span>{p.coap_type_name ?? '—'} {p.coap_code ?? ''}</span>
        <span className="mono pkt-uri">{p.coap_uri_path || '—'}</span>
        <span className="mono meta">{p.frame_len ?? '—'}B</span>
        {p.is_dropped && <span className="dropped-badge">{'⌫'} DROP</span>}
      </button>
      {open && (
        <dl className="pkt-detail">
          {([
            ['Timestamp', fmtEpochNs(p.timestamp_ns)],
            ['Label', p.label ?? '—'],
            ['Dropped', p.is_dropped ? 'yes' : 'no'],
            ['Device', p.device_id ?? '—'],
            ['Protocols', p.protocols ?? '—'],
            ['Eth src → dst', `${p.eth_src ?? '—'} → ${p.eth_dst ?? '—'}`],
            ['IP src → dst', `${p.ip_src ?? '—'} → ${p.ip_dst ?? '—'}`],
            ['IP flags / TTL / proto', `${p.ip_flags ?? '—'} / ${p.ip_ttl ?? '—'} / ${p.ip_proto ?? '—'}`],
            ['IP checksum', p.ip_checksum ?? '—'],
            ['UDP src → dst port', `${p.udp_src_port ?? '—'} → ${p.udp_dst_port ?? '—'}`],
            ['CoAP type', `${p.coap_type_name ?? '—'} (${p.coap_type ?? '—'})`],
            ['CoAP code', p.coap_code ?? '—'],
            ['CoAP message id', p.coap_message_id ?? '—'],
            ['CoAP token', p.coap_token ?? '—'],
            ['CoAP URI path', p.coap_uri_path || '—'],
            ['CoAP payload', p.coap_payload || '—'],
            ['Payload / raw len', `${p.coap_payload_len ?? '—'} / ${p.coap_raw_len ?? '—'}`],
            ['Frame len', p.frame_len ?? '—'],
          ] as [string, string | number][]).map(([k, v]) => (
            <div key={k} className="pkt-kv">
              <dt>{k}</dt><dd className="mono">{String(v)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  )
}
