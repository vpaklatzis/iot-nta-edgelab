import type {
  ClassificationListResponse,
  ClassificationStatsResponse,
  EnforceRequest,
  Filters,
  MitigationListResponse,
  PacketListResponse,
  StatsResponse,
} from './types'

const BASE = '/api'

export async function fetchPackets(
  filters: Partial<Filters>,
  limit: number,
  offset: number,
): Promise<PacketListResponse> {
  const params = new URLSearchParams()
  params.set('limit', String(limit))
  params.set('offset', String(offset))
  for (const [k, v] of Object.entries(filters)) {
    if (v) params.set(k, v)
  }
  const res = await fetch(`${BASE}/packets?${params}`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function fetchStats(): Promise<StatsResponse> {
  const res = await fetch(`${BASE}/stats`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function fetchClassifications(
  limit: number,
  offset: number,
  label?: string,
  fromNs?: string,
  toNs?: string,
): Promise<ClassificationListResponse> {
  const params = new URLSearchParams()
  params.set('limit', String(limit))
  params.set('offset', String(offset))
  if (label) params.set('label', label)
  if (fromNs) params.set('from_ns', fromNs)
  if (toNs) params.set('to_ns', toNs)
  const res = await fetch(`${BASE}/classifications?${params}`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

// Build a CSV-export URL for the given endpoint, carrying only the truthy
// query params so the download honours the current filters / time window.
export function csvHref(path: string, params: Record<string, string | undefined>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v) q.set(k, v)
  }
  const qs = q.toString()
  return qs ? `${BASE}${path}?${qs}` : `${BASE}${path}`
}

export async function fetchClassificationStats(): Promise<ClassificationStatsResponse> {
  const res = await fetch(`${BASE}/classifications/stats`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function fetchMitigations(status?: string): Promise<MitigationListResponse> {
  const params = new URLSearchParams()
  if (status) params.set('status', status)
  const res = await fetch(`${BASE}/mitigations?${params}`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function enforceMitigation(id: number, req: EnforceRequest): Promise<void> {
  const res = await fetch(`${BASE}/mitigations/${id}/enforce`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(req),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
}

export async function clearMitigation(id: number): Promise<void> {
  const res = await fetch(`${BASE}/mitigations/${id}`, { method: 'DELETE' })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
}
