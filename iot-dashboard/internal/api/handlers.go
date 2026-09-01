package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// packetRow mirrors a row from coap_packets with all columns.
type packetRow struct {
	ID             int64   `json:"id"`
	TimestampNS    int64   `json:"timestamp_ns"`
	TimestampHuman string  `json:"timestamp_human"`
	FrameLen       *int    `json:"frame_len"`
	Protocols      *string `json:"protocols"`
	EthSrc         *string `json:"eth_src"`
	EthDst         *string `json:"eth_dst"`
	IPSrc          *string `json:"ip_src"`
	IPDst          *string `json:"ip_dst"`
	IPFlags        *string `json:"ip_flags"`
	IPTTL          *int16  `json:"ip_ttl"`
	IPProto        *int16  `json:"ip_proto"`
	IPChecksum     *string `json:"ip_checksum"`
	UDPSrcPort     *int    `json:"udp_src_port"`
	UDPDstPort     *int    `json:"udp_dst_port"`
	CoAPType       *int16  `json:"coap_type"`
	CoAPTypeName   *string `json:"coap_type_name"`
	CoAPCode       *string `json:"coap_code"`
	CoAPMessageID  *int    `json:"coap_message_id"`
	CoAPToken      *string `json:"coap_token"`
	CoAPURIPath    *string `json:"coap_uri_path"`
	CoAPPayload    *string `json:"coap_payload"`
	CoAPPayloadLen *int    `json:"coap_payload_len"`
	CoAPRawLen     *int    `json:"coap_raw_len"`
	Label          *string `json:"label"`
	DeviceID       *string `json:"device_id"`
	IsDropped      *bool   `json:"is_dropped"`
}

type listResponse struct {
	Packets []packetRow `json:"packets"`
	Total   int64       `json:"total"`
	Limit   int         `json:"limit"`
	Offset  int         `json:"offset"`
}

type statsResponse struct {
	TotalPackets    int64   `json:"total_packets"`
	BenignCount     int64   `json:"benign_count"`
	AttackCount     int64   `json:"attack_count"`
	PacketsPerSec   float64 `json:"packets_per_second"`
	WindowSeconds   int     `json:"window_seconds"`
	LatestTimestamp int64   `json:"latest_timestamp_ns"`
	DroppedCount    int64   `json:"dropped_count"`
}

// handler holds a reference to the pgxpool used by all endpoint functions.
type handler struct {
	pool *pgxpool.Pool
	hub  *eventHub // SSE fan-out for live updates
}

// packetWhere builds the WHERE clause + positional args shared by the packet
// list, CSV export, and any other coap_packets query. Placeholders are $1..$N
// where N == len(args); callers append further params (limit/offset) as $N+1…
func packetWhere(q url.Values) (string, []any) {
	var conditions []string
	var args []any

	add := func(col, val string) {
		if val != "" {
			args = append(args, val)
			conditions = append(conditions, fmt.Sprintf("%s = $%d", col, len(args)))
		}
	}
	add("label", q.Get("label"))
	add("ip_src", q.Get("ip_src"))
	add("ip_dst", q.Get("ip_dst"))
	add("device_id", q.Get("device_id"))
	add("coap_code", q.Get("coap_code"))

	if v := q.Get("is_dropped"); v == "true" || v == "false" {
		args = append(args, v == "true")
		conditions = append(conditions, fmt.Sprintf("is_dropped = $%d", len(args)))
	}
	if v := q.Get("from_ns"); v != "" {
		if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
			args = append(args, ts)
			conditions = append(conditions, fmt.Sprintf("timestamp_ns >= $%d", len(args)))
		}
	}
	if v := q.Get("to_ns"); v != "" {
		if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
			args = append(args, ts)
			conditions = append(conditions, fmt.Sprintf("timestamp_ns < $%d", len(args)))
		}
	}

	if len(conditions) == 0 {
		return "", args
	}
	return "WHERE " + strings.Join(conditions, " AND "), args
}

// classificationWhere builds the WHERE clause + args for llm_classifications
// queries (label + window time bounds), shared by the list and CSV endpoints.
func classificationWhere(q url.Values) (string, []any) {
	var conditions []string
	var args []any

	if v := q.Get("label"); v != "" {
		args = append(args, v)
		conditions = append(conditions, fmt.Sprintf("llm_label = $%d", len(args)))
	}
	if v := q.Get("from_ns"); v != "" {
		if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
			args = append(args, ts)
			conditions = append(conditions, fmt.Sprintf("window_start_ns >= $%d", len(args)))
		}
	}
	if v := q.Get("to_ns"); v != "" {
		if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
			args = append(args, ts)
			conditions = append(conditions, fmt.Sprintf("window_start_ns < $%d", len(args)))
		}
	}

	if len(conditions) == 0 {
		return "", args
	}
	return "WHERE " + strings.Join(conditions, " AND "), args
}

// handlePackets serves GET /api/packets
// Query params: limit, offset, label, ip_src, ip_dst, device_id, from_ns, to_ns, coap_code
func (h *handler) handlePackets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()

	limit := clampInt(q.Get("limit"), 1, 500, 50)
	offset := clampInt(q.Get("offset"), 0, 1<<30, 0)

	where, args := packetWhere(q)

	// Count query (runs against the hypertable index — fast for time-bounded queries).
	countSQL := fmt.Sprintf(`SELECT COUNT(*) FROM coap_packets %s`, where)
	var total int64
	if err := h.pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		jsonError(w, "query error", http.StatusInternalServerError)
		return
	}

	// Data query, most recent first.
	dataSQL := fmt.Sprintf(`
		SELECT id, timestamp_ns, timestamp_human,
		       frame_len, protocols, eth_src, eth_dst,
		       ip_src, ip_dst, ip_flags, ip_ttl, ip_proto, ip_checksum,
		       udp_src_port, udp_dst_port,
		       coap_type, coap_type_name, coap_code, coap_message_id,
		       coap_token, coap_uri_path, coap_payload, coap_payload_len, coap_raw_len,
		       label, device_id, is_dropped
		FROM coap_packets %s
		ORDER BY timestamp_ns DESC
		LIMIT $%d OFFSET $%d`,
		where, len(args)+1, len(args)+2)

	args = append(args, limit, offset)
	rows, err := h.pool.Query(ctx, dataSQL, args...)
	if err != nil {
		jsonError(w, "query error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	packets := make([]packetRow, 0, limit)
	for rows.Next() {
		var p packetRow
		if err := rows.Scan(
			&p.ID, &p.TimestampNS, &p.TimestampHuman,
			&p.FrameLen, &p.Protocols, &p.EthSrc, &p.EthDst,
			&p.IPSrc, &p.IPDst, &p.IPFlags, &p.IPTTL, &p.IPProto, &p.IPChecksum,
			&p.UDPSrcPort, &p.UDPDstPort,
			&p.CoAPType, &p.CoAPTypeName, &p.CoAPCode, &p.CoAPMessageID,
			&p.CoAPToken, &p.CoAPURIPath, &p.CoAPPayload, &p.CoAPPayloadLen, &p.CoAPRawLen,
			&p.Label, &p.DeviceID, &p.IsDropped,
		); err != nil {
			jsonError(w, "scan error", http.StatusInternalServerError)
			return
		}
		packets = append(packets, p)
	}

	jsonOK(w, listResponse{
		Packets: packets,
		Total:   total,
		Limit:   limit,
		Offset:  offset,
	})
}

// handleStats serves GET /api/stats
func (h *handler) handleStats(w http.ResponseWriter, r *http.Request) {
	resp, err := h.computeStats(r.Context())
	if err != nil {
		jsonError(w, "stats query error", http.StatusInternalServerError)
		return
	}
	jsonOK(w, resp)
}

// computeStats runs the live-counter queries. Shared by GET /api/stats and the
// SSE broadcaster so both report identical numbers.
func (h *handler) computeStats(ctx context.Context) (statsResponse, error) {
	// Window for rate calculation: last 60 seconds.
	const windowSec = 60
	windowNS := int64(windowSec) * 1_000_000_000
	nowNS := time.Now().UnixNano()
	fromNS := nowNS - windowNS

	var resp statsResponse
	resp.WindowSeconds = windowSec

	// Total and per-label counts (excluding dropped packets).
	rows, err := h.pool.Query(ctx, `
		SELECT label, COUNT(*)
		FROM coap_packets
		WHERE is_dropped = false
		GROUP BY label`)
	if err != nil {
		return resp, err
	}
	for rows.Next() {
		var label string
		var count int64
		if err := rows.Scan(&label, &count); err != nil {
			rows.Close()
			return resp, err
		}
		resp.TotalPackets += count
		switch label {
		case "Benign":
			resp.BenignCount = count
		case "CoAP Amplification", "MQTT DoS", "MQTT Malformed Data", "TCP Scan", "Telnet Brute Force":
			resp.AttackCount += count // MQTT + TCP attacks count too (Other = anomaly, excluded)
		}
	}
	rows.Close()

	// Dropped packet count.
	_ = h.pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM coap_packets WHERE is_dropped = true`).
		Scan(&resp.DroppedCount)

	// Packets per second in the last 60s window (forwarded only).
	var windowCount int64
	_ = h.pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM coap_packets
		WHERE timestamp_ns >= $1 AND is_dropped = false`, fromNS).Scan(&windowCount)
	resp.PacketsPerSec = float64(windowCount) / float64(windowSec)

	// Most recent packet timestamp.
	_ = h.pool.QueryRow(ctx, `
		SELECT COALESCE(MAX(timestamp_ns), 0) FROM coap_packets`).
		Scan(&resp.LatestTimestamp)

	return resp, nil
}

// handleHealth serves GET /api/health
func (h *handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := h.pool.Ping(r.Context()); err != nil {
		jsonError(w, "database unreachable", http.StatusServiceUnavailable)
		return
	}
	jsonOK(w, map[string]string{"status": "ok"})
}

// ── LLM classification endpoints ─────────────────────────────────────────────

type classificationRow struct {
	ID             int64   `json:"id"`
	WindowStartNS  int64   `json:"window_start_ns"`
	WindowEndNS    int64   `json:"window_end_ns"`
	PacketCount    int     `json:"packet_count"`
	LLMLabel       string  `json:"llm_label"`
	HeuristicLabel *string `json:"heuristic_label"`
	RawResponse    *string `json:"raw_response"`
	ClassifiedAt   int64   `json:"classified_at"`
	ModelName      string  `json:"model_name"`
	LatencyMS      *int    `json:"latency_ms"`
	Confidence     float64 `json:"confidence"`
}

type classificationListResponse struct {
	Classifications []classificationRow `json:"classifications"`
	Total           int64               `json:"total"`
	Limit           int                 `json:"limit"`
	Offset          int                 `json:"offset"`
}

// handleClassifications serves GET /api/classifications
// Query params: limit, offset, label, from_ns, to_ns
func (h *handler) handleClassifications(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()

	limit := clampInt(q.Get("limit"), 1, 500, 50)
	offset := clampInt(q.Get("offset"), 0, 1<<30, 0)

	where, args := classificationWhere(q)

	var total int64
	if err := h.pool.QueryRow(ctx,
		fmt.Sprintf(`SELECT COUNT(*) FROM llm_classifications %s`, where),
		args...).Scan(&total); err != nil {
		jsonError(w, "query error", http.StatusInternalServerError)
		return
	}

	dataSQL := fmt.Sprintf(`
		SELECT id, window_start_ns, window_end_ns, packet_count,
		       llm_label, heuristic_label, raw_response,
		       classified_at, model_name, latency_ms, COALESCE(confidence, 0.85)
		FROM llm_classifications %s
		ORDER BY window_start_ns DESC
		LIMIT $%d OFFSET $%d`, where, len(args)+1, len(args)+2)

	args = append(args, limit, offset)
	rows, err := h.pool.Query(ctx, dataSQL, args...)
	if err != nil {
		jsonError(w, "query error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	results := make([]classificationRow, 0, limit)
	for rows.Next() {
		var c classificationRow
		if err := rows.Scan(
			&c.ID, &c.WindowStartNS, &c.WindowEndNS, &c.PacketCount,
			&c.LLMLabel, &c.HeuristicLabel, &c.RawResponse,
			&c.ClassifiedAt, &c.ModelName, &c.LatencyMS, &c.Confidence,
		); err != nil {
			jsonError(w, "scan error", http.StatusInternalServerError)
			return
		}
		results = append(results, c)
	}

	jsonOK(w, classificationListResponse{
		Classifications: results,
		Total:           total,
		Limit:           limit,
		Offset:          offset,
	})
}

type classificationStatsResponse struct {
	TotalWindows   int64   `json:"total_windows"`
	BenignCount    int64   `json:"benign_count"`
	AttackCount    int64   `json:"attack_count"`
	AvgLatencyMS   float64 `json:"avg_latency_ms"`
	AgreementRate  float64 `json:"agreement_rate"`
	LatestWindowNS int64   `json:"latest_window_ns"`
}

// handleClassificationStats serves GET /api/classifications/stats
func (h *handler) handleClassificationStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var resp classificationStatsResponse
	where, args := classificationWhere(r.URL.Query())

	// Compute all statistics over the same optional label/time range as the
	// classification list endpoint. Time bounds are half-open [from_ns, to_ns).
	var agree, total int64
	err := h.pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT COUNT(*),
		       COUNT(*) FILTER (WHERE llm_label = 'Benign'),
		       COUNT(*) FILTER (WHERE llm_label IN
		           ('CoAP Amplification', 'MQTT DoS', 'MQTT Malformed Data',
		            'TCP Scan', 'Telnet Brute Force')),
		       COALESCE(AVG(latency_ms), 0),
		       COUNT(*) FILTER (WHERE heuristic_label IS NOT NULL
		           AND heuristic_label <> '' AND llm_label = heuristic_label),
		       COUNT(*) FILTER (WHERE heuristic_label IS NOT NULL
		           AND heuristic_label <> ''),
		       COALESCE(MAX(window_start_ns), 0)
		FROM llm_classifications %s`, where), args...).Scan(
		&resp.TotalWindows,
		&resp.BenignCount,
		&resp.AttackCount,
		&resp.AvgLatencyMS,
		&agree,
		&total,
		&resp.LatestWindowNS,
	)
	if err != nil {
		jsonError(w, "stats query error", http.StatusInternalServerError)
		return
	}
	if total > 0 {
		resp.AgreementRate = float64(agree) / float64(total) * 100
	}

	jsonOK(w, resp)
}

// ── helpers ──────────────────────────────────────────────────────────────────

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func clampInt(s string, min, max, def int) int {
	v, err := strconv.Atoi(s)
	if err != nil || v < min {
		return def
	}
	if v > max {
		return max
	}
	return v
}
