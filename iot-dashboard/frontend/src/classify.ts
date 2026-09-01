// Shared classification-display logic so the Q3 table and the detail drawer
// render label semantics, match, "affected", and explanation identically.
// (Keeps the accuracy fixes — empty-heuristic = "no comparison", per-class
// "affected", placeholder confidence never shown — in one place.)

export const ATTACK_LABELS = new Set(['CoAP Amplification', 'MQTT DoS', 'MQTT Malformed Data', 'TCP Scan', 'Telnet Brute Force'])

export type Semantic = 'benign' | 'attack' | 'neutral'

export function semanticOf(label: string | null): Semantic {
  if (label === 'Benign') return 'benign'
  if (label && ATTACK_LABELS.has(label)) return 'attack'
  return 'neutral'
}

export type MatchState = 'agree' | 'disagree' | 'none'

// A window with no gateway label (NULL or empty string) is "none" — there is
// nothing to compare, which is NOT a disagreement.
export function matchState(llmLabel: string, heuristicLabel: string | null): MatchState {
  if (!heuristicLabel) return 'none'
  return llmLabel === heuristicLabel ? 'agree' : 'disagree'
}

export interface Affected { semantic: Semantic; text: string }

export function affectedOf(llmLabel: string): Affected {
  if (llmLabel === 'CoAP Amplification') return { semantic: 'attack', text: 'Gateway ← Attack' }
  if (llmLabel === 'MQTT DoS') return { semantic: 'attack', text: 'Broker ← Attack' }
  if (llmLabel === 'MQTT Malformed Data') return { semantic: 'attack', text: 'Broker ← Malformed' }
  if (llmLabel === 'TCP Scan') return { semantic: 'attack', text: 'Hosts ← Scan' }
  if (llmLabel === 'Telnet Brute Force') return { semantic: 'attack', text: 'Device ← Brute Force' }
  if (semanticOf(llmLabel) === 'attack') return { semantic: 'attack', text: 'Attack' }
  if (llmLabel === 'Benign') return { semantic: 'benign', text: 'Sensors → Normal' }
  return { semantic: 'neutral', text: 'Anomaly (Other)' }
}

// Extract the human-readable Explanation from the stored raw model output,
// tolerating truncated JSON via a regex fallback.
export function parseExplanation(raw: string | null): string {
  if (!raw) return '—'
  try {
    const parsed = JSON.parse(raw)
    if (parsed.Explanation) return parsed.Explanation
  } catch { /* truncated JSON */ }
  const m = raw.match(/"Explanation"\s*:\s*"([^"]+)/)
  return m ? m[1] : '—'
}
