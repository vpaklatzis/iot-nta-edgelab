// Mirrors the Go packetRow struct returned by GET /api/packets.
export interface Packet {
  id: number
  timestamp_ns: number
  timestamp_human: string
  frame_len: number | null
  protocols: string | null
  eth_src: string | null
  eth_dst: string | null
  ip_src: string | null
  ip_dst: string | null
  ip_flags: string | null
  ip_ttl: number | null
  ip_proto: number | null
  ip_checksum: string | null
  udp_src_port: number | null
  udp_dst_port: number | null
  coap_type: number | null
  coap_type_name: string | null
  coap_code: string | null
  coap_message_id: number | null
  coap_token: string | null
  coap_uri_path: string | null
  coap_payload: string | null
  coap_payload_len: number | null
  coap_raw_len: number | null
  label: string | null
  device_id: string | null
  is_dropped: boolean | null
}

export interface PacketListResponse {
  packets: Packet[]
  total: number
  limit: number
  offset: number
}

export interface StatsResponse {
  total_packets: number
  benign_count: number
  attack_count: number
  packets_per_second: number
  window_seconds: number
  latest_timestamp_ns: number
  dropped_count: number
}

export interface Filters {
  label: string
  ip_src: string
  ip_dst: string
  device_id: string
  coap_code: string
  from_ns: string
  to_ns: string
  is_dropped: string
}

// Mirrors the Go classificationRow struct returned by GET /api/classifications.
export interface Classification {
  id: number
  window_start_ns: number
  window_end_ns: number
  packet_count: number
  llm_label: string
  heuristic_label: string | null
  raw_response: string | null
  classified_at: number
  model_name: string
  latency_ms: number | null
  confidence: number
}

export interface ClassificationListResponse {
  classifications: Classification[]
  total: number
  limit: number
  offset: number
}

export interface ClassificationStatsResponse {
  total_windows: number
  benign_count: number
  attack_count: number
  avg_latency_ms: number
  agreement_rate: number
  latest_window_ns: number
}

// Mirrors Go mitigationRow returned by GET /api/mitigations.
export interface Mitigation {
  id: number
  window_id: number
  source_ips: string[]
  top_resource: string
  confidence: number
  proposed_action: string
  proposed_max_rps: number | null
  proposed_ttl_s: number
  status: 'pending' | 'enforced' | 'cleared' | 'expired'
  created_at: string
  enforced_at: string | null
  ack_received_at: string | null
}

export interface MitigationListResponse {
  mitigations: Mitigation[]
  total: number
}

export interface EnforceRequest {
  action: string
  source_ip: string
  resource: string
  max_rps: number
  ttl_seconds: number
}
