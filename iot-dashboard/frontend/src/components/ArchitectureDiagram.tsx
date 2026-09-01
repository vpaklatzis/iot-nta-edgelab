import { useMemo } from 'react'
import type { ClassificationStatsResponse, Mitigation, Packet, StatsResponse } from '../types'

interface Props {
  stats: StatsResponse | null
  clsStats: ClassificationStatsResponse | null
  enforcedMitigations: Mitigation[]
  recentPackets: Packet[]
  highlightedNodes: string[]
  onNodeClick: (nodeId: string) => void
}

/* ── Palette (mirrors App.css "Graphite Console" tokens; SVG presentation
   attributes can't read CSS vars, so the hex values live here too) ─────────── */
const C = {
  bg: '#0a0b0d',
  surfaceRaised: '#16181c',
  border: '#23262d',
  text: '#f2f4f8',
  benign: '#3ad29f',
  attack: '#ff5470',
  warning: '#f5a623',
  neutral: '#8a93a3',
  accent: '#7c8cff',
  llm: '#b08cff',
}

/* ── Node layout ───────────────────────────────────────────────────────────── */

interface NodeDef {
  id: string
  label: string
  sublabel?: string
  glyph: string
  x: number
  y: number
  w: number
  h: number
  color: string
}

const SENSOR_IDS = ['temperature', 'humidity', 'pressure', 'motion'] as const
const SENSOR_GLYPHS: Record<string, string> = {
  temperature: 'thermo',
  humidity: 'droplet',
  pressure: 'gauge',
  motion: 'signal',
}

function buildNodes(
  stats: StatsResponse | null,
  clsStats: ClassificationStatsResponse | null,
  enforcedCount: number,
  activeSensors: Set<string>,
  droppedCount: number,
): NodeDef[] {
  const nodes: NodeDef[] = []

  SENSOR_IDS.forEach((id, i) => {
    const active = activeSensors.has(id)
    nodes.push({
      id: `sensor-${id}`,
      label: id.charAt(0).toUpperCase() + id.slice(1),
      sublabel: active ? 'RECENT' : 'IDLE',
      glyph: SENSOR_GLYPHS[id],
      x: 15, y: 25 + i * 88,
      w: 115, h: 60,
      color: active ? C.benign : C.neutral,
    })
  })

  // Show the ATTACKER node for gateway-detected CoAP packets OR LLM-classified attack windows
  // (MQTT DoS / Malformed have no packet-level gateway label, so window-level is their only signal).
  const gwAttack = stats?.attack_count ?? 0
  const winAttack = clsStats?.attack_count ?? 0
  if (gwAttack > 0 || winAttack > 0) {
    const parts: string[] = []
    if (gwAttack > 0) parts.push(`${gwAttack.toLocaleString()} pkts`)
    if (winAttack > 0) parts.push(`${winAttack.toLocaleString()} windows`)
    nodes.push({
      id: 'attack',
      label: 'ATTACKER',
      sublabel: parts.join(' · '),
      glyph: 'alert',
      x: 15, y: 390,
      w: 115, h: 60,
      color: C.attack,
    })
  }

  const gwSub = enforcedCount > 0 ? `FILTERING (${enforcedCount})` : 'PASSTHROUGH'
  nodes.push({
    id: 'gateway',
    label: 'Gateway',
    sublabel: gwSub,
    glyph: enforcedCount > 0 ? 'shield' : 'globe',
    x: 225, y: 145,
    w: 135, h: 105,
    color: enforcedCount > 0 ? C.warning : C.accent,
  })

  if (droppedCount > 0) {
    nodes.push({
      id: 'dropped',
      label: 'DROPPED',
      sublabel: `${droppedCount.toLocaleString()} pkts`,
      glyph: 'ban',
      x: 245, y: 310,
      w: 115, h: 60,
      color: C.warning,
    })
  }

  nodes.push({
    id: 'mqtt',
    label: 'MQTT',
    sublabel: 'Mosquitto',
    glyph: 'mail',
    x: 435, y: 55,
    w: 120, h: 60,
    color: C.neutral,
  })

  nodes.push({
    id: 'dashboard',
    label: 'Dashboard',
    sublabel: 'Go + React',
    glyph: 'monitor',
    x: 435, y: 285,
    w: 120, h: 60,
    color: C.accent,
  })

  const latency = clsStats ? `${Math.round(clsStats.avg_latency_ms)}ms` : '—'
  nodes.push({
    id: 'llm',
    label: 'LLM',
    sublabel: latency,
    glyph: 'chip',
    x: 645, y: 55,
    w: 120, h: 60,
    color: C.llm,
  })

  const totalPkts = stats ? stats.total_packets.toLocaleString() : '—'
  nodes.push({
    id: 'timescaledb',
    label: 'TimescaleDB',
    sublabel: `${totalPkts} fwd`,
    glyph: 'db',
    x: 645, y: 285,
    w: 120, h: 60,
    color: C.neutral,
  })

  return nodes
}

/* ── Edge layout — hairlines; contrast comes from TEMPO, not glow ───────────── */

interface EdgeDef {
  id: string
  path: string
  color: string
  dashed?: boolean
  particleDuration: number
  particleCount: number
  show: boolean
  label?: string
  labelPos?: { x: number; y: number }
  thick?: boolean
}

function buildEdges(
  stats: StatsResponse | null,
  clsStats: ClassificationStatsResponse | null,
  enforcedCount: number,
  droppedCount: number,
): EdgeDef[] {
  const hasAttack = (stats?.attack_count ?? 0) > 0
  const hasEnforced = enforcedCount > 0
  const hasDropped = droppedCount > 0
  const llmActive = clsStats
    ? (Date.now() - clsStats.latest_window_ns / 1_000_000) < 15_000
    : false

  return [
    {
      id: 'sensors-gw',
      path: 'M 130 110 C 178 110 178 198 225 198',
      color: C.accent,
      particleDuration: 3.8,
      particleCount: 3,
      show: true,
      label: 'CoAP',
      labelPos: { x: 176, y: 140 },
    },
    {
      id: 'attack-gw',
      path: 'M 130 420 C 185 420 185 230 225 230',
      color: C.attack,
      particleDuration: 0.8,
      particleCount: 8,
      show: hasAttack,
      label: 'FLOOD',
      labelPos: { x: 168, y: 372 },
      thick: true,
    },
    {
      id: 'gw-mqtt',
      path: 'M 360 175 C 390 130 410 105 435 85',
      color: C.neutral,
      particleDuration: 3.2,
      particleCount: 2,
      show: true,
      label: 'MQTT',
      labelPos: { x: 386, y: 116 },
    },
    {
      id: 'mqtt-dash',
      path: 'M 495 115 L 495 285',
      color: C.neutral,
      particleDuration: 3.2,
      particleCount: 2,
      show: true,
    },
    {
      id: 'dash-llm',
      path: 'M 555 300 C 595 255 615 155 645 105',
      color: C.llm,
      particleDuration: 2.5,
      particleCount: 2,
      show: llmActive,
      label: 'classify',
      labelPos: { x: 600, y: 192 },
    },
    {
      id: 'dash-db',
      path: 'M 555 315 L 645 315',
      color: C.neutral,
      particleDuration: 3.8,
      particleCount: 2,
      show: true,
      label: 'insert',
      labelPos: { x: 592, y: 308 },
    },
    {
      id: 'control-path',
      path: 'M 475 285 C 405 255 375 255 355 225',
      color: C.warning,
      dashed: true,
      particleDuration: 2,
      particleCount: 3,
      show: hasEnforced,
      label: 'mitigate',
      labelPos: { x: 396, y: 268 },
    },
    {
      id: 'gw-dropped',
      path: 'M 292 250 L 302 310',
      color: C.warning,
      dashed: true,
      particleDuration: 2.2,
      particleCount: 2,
      show: hasDropped,
      label: 'blocked',
      labelPos: { x: 311, y: 286 },
    },
  ]
}

/* ── Monoline icons (14×14 coordinate space, stroked in the node color) ─────── */

function NodeIcon({ glyph, color }: { glyph: string; color: string }) {
  const common = {
    fill: 'none',
    stroke: color,
    strokeWidth: 1.4,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
  }
  switch (glyph) {
    case 'thermo':
      return <g {...common}><rect x="5.4" y="1.5" width="3.2" height="7" rx="1.6" /><circle cx="7" cy="10.4" r="2.6" /></g>
    case 'droplet':
      return <g {...common}><path d="M7 1.5 C7 1.5 11 6 11 9 A4 4 0 0 1 3 9 C3 6 7 1.5 7 1.5 Z" /></g>
    case 'gauge':
      return <g {...common}><path d="M2 10.2 A5 5 0 0 1 12 10.2" /><path d="M7 10.2 L10 7.4" /></g>
    case 'signal':
      return <g {...common}><circle cx="7" cy="10.4" r="1" /><path d="M4.4 8.6 A3.6 3.6 0 0 1 9.6 8.6" /><path d="M2.6 6.8 A6.2 6.2 0 0 1 11.4 6.8" /></g>
    case 'shield':
      return <g {...common}><path d="M7 1.6 L11.4 3.4 V6.8 C11.4 9.6 9.4 11.6 7 12.4 C4.6 11.6 2.6 9.6 2.6 6.8 V3.4 Z" /></g>
    case 'globe':
      return <g {...common}><circle cx="7" cy="7" r="5.2" /><path d="M1.8 7 H12.2" /><path d="M7 1.8 C9.4 4.2 9.4 9.8 7 12.2 C4.6 9.8 4.6 4.2 7 1.8" /></g>
    case 'alert':
      return <g {...common}><path d="M7 1.8 L12.4 11.4 H1.6 Z" /><path d="M7 5.6 V8.4" /><path d="M7 10.2 V10.3" /></g>
    case 'ban':
      return <g {...common}><circle cx="7" cy="7" r="5.2" /><path d="M3.3 3.3 L10.7 10.7" /></g>
    case 'mail':
      return <g {...common}><rect x="1.8" y="3" width="10.4" height="8" rx="1.4" /><path d="M2.4 3.8 L7 7.4 L11.6 3.8" /></g>
    case 'monitor':
      return <g {...common}><rect x="1.8" y="2.2" width="10.4" height="7.2" rx="1" /><path d="M5 11.8 H9" /><path d="M7 9.4 V11.8" /></g>
    case 'chip':
      return <g {...common}><rect x="3.4" y="3.4" width="7.2" height="7.2" rx="1.2" /><path d="M5.6 1.6 V3.4 M8.4 1.6 V3.4 M5.6 10.6 V12.4 M8.4 10.6 V12.4 M1.6 5.6 H3.4 M1.6 8.4 H3.4 M10.6 5.6 H12.4 M10.6 8.4 H12.4" /></g>
    case 'db':
      return <g {...common}><ellipse cx="7" cy="3.2" rx="4.6" ry="1.8" /><path d="M2.4 3.2 V10.8 C2.4 11.8 4.4 12.6 7 12.6 C9.6 12.6 11.6 11.8 11.6 10.8 V3.2" /><path d="M2.4 7 C2.4 8 4.4 8.8 7 8.8 C9.6 8.8 11.6 8 11.6 7" /></g>
    default:
      return null
  }
}

/* ── Tooltip ───────────────────────────────────────────────────────────────── */

function nodeTooltip(
  nodeId: string,
  stats: StatsResponse | null,
  clsStats: ClassificationStatsResponse | null,
  enforcedCount: number,
): string {
  switch (nodeId) {
    case 'gateway':
      return enforcedCount > 0
        ? `Gateway (FilterManager)\nActive rules: ${enforcedCount}\nActions: block / rate-limit / restrict`
        : 'Gateway (FilterManager)\nNo active filters — all traffic passes through'
    case 'llm':
      if (!clsStats) return 'LLM — Gemma 4 E4B (4B params)\nWaiting for first classification...'
      return `LLM — Gemma 4 E4B (4B params)\nAvg latency: ${Math.round(clsStats.avg_latency_ms)}ms\nAgreement: ${clsStats.agreement_rate.toFixed(1)}%\nWindows classified: ${clsStats.total_windows}`
    case 'timescaledb':
      return `TimescaleDB (PostgreSQL)\nForwarded packets: ${stats?.total_packets?.toLocaleString() ?? '—'} (dropped packets are also stored)\nHypertable with hourly chunks`
    case 'mqtt':
      return 'Eclipse Mosquitto (MQTT Broker)\nTopics: iot/coap/traffic/# | iot/coap/control/#'
    case 'dashboard':
      return 'Dashboard — Go backend + React SPA\nMQTT ingest | LLM classifier | REST API'
    case 'dropped':
      return `Dropped Packets (FilterManager)\n${stats?.dropped_count?.toLocaleString() ?? 0} packets blocked\nAudit trail stored in TimescaleDB`
    case 'attack':
      return `CoAP Amplification Attack\n${stats?.attack_count?.toLocaleString() ?? 0} attack packets detected\nNON 2.05 Content flood`
    default:
      if (nodeId.startsWith('sensor-')) {
        const name = nodeId.replace('sensor-', '')
        return `IoT Sensor: ${name}\nCoAP CON GET /sensors/${name}\n"RECENT" = seen in the latest packets shown (not a live status)`
      }
      return nodeId
  }
}

/* ── Component ─────────────────────────────────────────────────────────────── */

export function ArchitectureDiagram({
  stats,
  clsStats,
  enforcedMitigations,
  recentPackets,
  highlightedNodes,
  onNodeClick,
}: Props) {
  const enforcedCount = enforcedMitigations.length

  const activeSensors = useMemo(() => {
    const set = new Set<string>()
    for (const p of recentPackets) {
      if (p.device_id && SENSOR_IDS.includes(p.device_id as typeof SENSOR_IDS[number])) {
        set.add(p.device_id)
      }
    }
    return set
  }, [recentPackets])

  const droppedCount = stats?.dropped_count ?? 0
  const hasAttack = (stats?.attack_count ?? 0) > 0

  const nodes = useMemo(
    () => buildNodes(stats, clsStats, enforcedCount, activeSensors, droppedCount),
    [stats, clsStats, enforcedCount, activeSensors, droppedCount],
  )

  const edges = useMemo(
    () => buildEdges(stats, clsStats, enforcedCount, droppedCount),
    [stats, clsStats, enforcedCount, droppedCount],
  )

  const hasHighlight = highlightedNodes.length > 0

  return (
    <svg className="architecture-diagram" viewBox="0 0 785 470" preserveAspectRatio="xMidYMid meet">
      <defs>
        <pattern id="grid" width="30" height="30" patternUnits="userSpaceOnUse">
          <path d="M 30 0 L 0 0 0 30" fill="none" stroke="rgba(255,255,255,0.025)" strokeWidth="1" />
        </pattern>
      </defs>

      {/* Background lattice */}
      <rect width="785" height="470" fill="url(#grid)" />

      {/* ── Edges ──────────────────────────────────────────────────────── */}
      {edges.filter(e => e.show).map(edge => {
        const strokeMain = edge.thick ? 2 : 1
        const mainOpacity = edge.thick ? 0.85 : 0.4
        const particleR = edge.thick ? 2.5 : 2

        return (
          <g key={edge.id}>
            {/* Main hairline */}
            <path
              d={edge.path}
              fill="none"
              stroke={edge.color}
              strokeWidth={strokeMain}
              strokeDasharray={edge.dashed ? '7 5' : undefined}
              opacity={mainOpacity}
            />
            {/* Flow particles — quiet data ticks */}
            {Array.from({ length: edge.particleCount }, (_, i) => (
              <circle
                key={i}
                r={particleR}
                fill={edge.color}
                className="flow-particle"
                style={{
                  offsetPath: `path('${edge.path}')`,
                  ['--particle-duration' as string]: `${edge.particleDuration}s`,
                  ['--particle-delay' as string]: `${-i * (edge.particleDuration / edge.particleCount)}s`,
                }}
              />
            ))}
            {/* Edge label — plain mono, no box */}
            {edge.label && edge.labelPos && (
              <text
                x={edge.labelPos.x}
                y={edge.labelPos.y}
                fill={edge.color}
                fontSize={8.5}
                fontFamily="var(--font-mono)"
                fontWeight={600}
                opacity={edge.thick ? 0.95 : 0.8}
                letterSpacing="0.04em"
              >
                {edge.label}
              </text>
            )}
          </g>
        )
      })}

      {/* ── Nodes ──────────────────────────────────────────────────────── */}
      {nodes.map(node => {
        const isHighlighted = highlightedNodes.includes(node.id)
        const isDimmed = hasHighlight && !isHighlighted
        const isAttack = node.id === 'attack'
        const isThreatFocus = isAttack || node.id === 'gateway'
        const isSensorActive = node.id.startsWith('sensor-') && activeSensors.has(node.id.replace('sensor-', ''))
        // When an attack is live (and the operator isn't hovering), the rest of
        // the graph recedes so the attacker → gateway story owns the dark.
        const isReceded = hasAttack && !hasHighlight && !isThreatFocus

        let className = 'diagram-node'
        if (isHighlighted) className += ' node-highlighted'
        if (isDimmed) className += ' node-dimmed'
        else if (isReceded) className += ' node-receded'
        if (isSensorActive && !isHighlighted && !isDimmed && !isReceded) className += ' node-sensor-active'

        return (
          <g
            key={node.id}
            className={className}
            transform={`translate(${node.x}, ${node.y})`}
            onClick={() => onNodeClick(node.id)}
          >
            <title>{nodeTooltip(node.id, stats, clsStats, enforcedCount)}</title>

            {/* Body */}
            <rect
              width={node.w}
              height={node.h}
              rx={6} ry={6}
              fill={C.surfaceRaised}
              stroke={node.color}
              strokeWidth={1}
              strokeOpacity={0.85}
            />
            {/* Machined top edge highlight */}
            <rect x={1.5} y={1} width={node.w - 3} height={1} fill="rgba(255,255,255,0.06)" />
            {/* Semantic left spine */}
            <rect x={0} y={9} width={3} height={node.h - 18} rx={1.5} fill={node.color} />

            {/* Attacker reticle ring */}
            {isAttack && (
              <g transform={`translate(${20}, ${node.h / 2})`}>
                <circle className="node-reticle" r={13} />
                <path className="node-reticle" d="M 0 -16 V -13 M 0 13 V 16 M -16 0 H -13 M 13 0 H 16" />
              </g>
            )}

            {/* Icon */}
            <g transform={`translate(13, ${node.h / 2 - 7})`}>
              <NodeIcon glyph={node.glyph} color={node.color} />
            </g>

            {/* Label */}
            <text
              x={34}
              y={node.h / 2 - (node.sublabel ? 5 : 0)}
              dominantBaseline="central"
              fill={C.text}
              fontSize={10.5}
              fontWeight={700}
              fontFamily="var(--font-sans)"
              letterSpacing="0.01em"
            >
              {node.label}
            </text>

            {/* Sublabel */}
            {node.sublabel && (
              <text
                x={34}
                y={node.h / 2 + 12}
                dominantBaseline="central"
                fill={node.color}
                fontSize={8}
                fontWeight={600}
                fontFamily="var(--font-mono)"
                letterSpacing="0.06em"
              >
                {node.sublabel}
              </text>
            )}
          </g>
        )
      })}
    </svg>
  )
}
