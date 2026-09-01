import type { ClassificationStatsResponse } from '../types'

interface Props {
  stats: ClassificationStatsResponse | null
  loading: boolean
}

export function ClassificationStats({ stats, loading }: Props) {
  const fmt = (n: number) => n.toLocaleString()

  const cards = [
    {
      label: 'Windows Classified',
      value: loading ? '...' : fmt(stats?.total_windows ?? 0),
      color: 'var(--color-neutral)',
    },
    {
      label: 'LLM: Benign',
      value: loading ? '...' : fmt(stats?.benign_count ?? 0),
      color: 'var(--color-benign)',
    },
    {
      label: 'LLM: Attack',
      value: loading ? '...' : fmt(stats?.attack_count ?? 0),
      color: 'var(--color-attack)',
    },
    {
      label: 'Agreement Rate',
      value: loading ? '...' : `${(stats?.agreement_rate ?? 0).toFixed(1)}%`,
      color: 'var(--color-accent)',
    },
    {
      label: 'Avg Latency',
      value: loading ? '...' : `${Math.round(stats?.avg_latency_ms ?? 0)} ms`,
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
