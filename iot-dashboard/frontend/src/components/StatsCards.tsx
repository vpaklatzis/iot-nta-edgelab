import type { StatsResponse } from '../types'

interface Props {
  stats: StatsResponse | null
  loading: boolean
}

export function StatsCards({ stats, loading }: Props) {
  const fmt = (n: number) => n.toLocaleString()
  const rate = stats ? stats.packets_per_second.toFixed(1) : '—'

  const cards = [
    {
      label: 'Total Packets',
      value: loading ? '…' : fmt(stats?.total_packets ?? 0),
      color: 'var(--color-neutral)',
    },
    {
      label: 'Benign',
      value: loading ? '…' : fmt(stats?.benign_count ?? 0),
      color: 'var(--color-benign)',
    },
    {
      label: 'CoAP Amplification',
      value: loading ? '…' : fmt(stats?.attack_count ?? 0),
      color: 'var(--color-attack)',
    },
    {
      label: `Pkt/s (last ${stats?.window_seconds ?? 60}s)`,
      value: loading ? '…' : rate,
      color: 'var(--color-neutral)',
    },
  ]

  return (
    <div className="stats-grid">
      {cards.map(c => (
        <div key={c.label} className="stat-card" style={{ borderTopColor: c.color }}>
          <span className="stat-value" style={{ color: c.color }}>
            {c.value}
          </span>
          <span className="stat-label">{c.label}</span>
        </div>
      ))}
    </div>
  )
}
