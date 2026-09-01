package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Cap exports so a stray request can't try to stream the entire hypertable.
const csvRowCap = 100_000

func csvTime(ns int64) string {
	if ns == 0 {
		return ""
	}
	return time.Unix(0, ns).UTC().Format("2006-01-02 15:04:05.000 UTC")
}

func strOf(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func intOf(p *int) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(*p)
}

func boolOf(p *bool) string {
	if p == nil {
		return ""
	}
	if *p {
		return "true"
	}
	return "false"
}

var csvExplRe = regexp.MustCompile(`"Explanation"\s*:\s*"((?:[^"\\]|\\.)*)"`)

// extractExplanation pulls the human-readable Explanation out of the stored raw
// model output — the same value the Q3 "Explanation" column shows — tolerating
// truncated JSON via a regex fallback.
func extractExplanation(raw *string) string {
	if raw == nil || *raw == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(*raw), &m) == nil {
		if e, ok := m["Explanation"].(string); ok {
			return e
		}
	}
	if g := csvExplRe.FindStringSubmatch(*raw); g != nil {
		return strings.ReplaceAll(strings.ReplaceAll(g[1], `\"`, `"`), `\n`, " ")
	}
	return ""
}

// deriveMatch mirrors the Q3 "Match" column: a window with no gateway label
// (NULL or empty string) is "no_gateway_label", NOT a disagreement.
func deriveMatch(llm string, heuristic *string) string {
	if heuristic == nil || *heuristic == "" {
		return "no_gateway_label"
	}
	if llm == *heuristic {
		return "agree"
	}
	return "disagree"
}

// deriveAffected mirrors the Q3 "Affected" column's per-class mapping.
func deriveAffected(llm string) string {
	switch llm {
	case "Benign":
		return "sensors"
	case "CoAP Amplification":
		return "gateway"
	case "MQTT DoS", "MQTT Malformed Data", "MQTT Brute Force":
		return "broker"
	case "TCP Scan":
		return "network"
	case "Telnet Brute Force":
		return "device"
	default: // Other / unknown → flagged anomaly, not "normal"
		return "anomaly"
	}
}

// handlePacketsCSV serves GET /api/packets.csv — the packet list (honouring the
// same filters as /api/packets) as a downloadable CSV, newest first.
func (h *handler) handlePacketsCSV(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	where, args := packetWhere(r.URL.Query())

	sql := fmt.Sprintf(`
		SELECT timestamp_ns, label, is_dropped, ip_src, ip_dst,
		       udp_src_port, udp_dst_port, coap_type_name, coap_code,
		       coap_uri_path, frame_len, device_id
		FROM coap_packets %s
		ORDER BY timestamp_ns DESC
		LIMIT %d`, where, csvRowCap)

	rows, err := h.pool.Query(ctx, sql, args...)
	if err != nil {
		jsonError(w, "query error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="packets.csv"`)
	cw := csv.NewWriter(w)
	defer cw.Flush()

	_ = cw.Write([]string{
		"timestamp_utc", "label", "dropped", "ip_src", "ip_dst",
		"udp_src_port", "udp_dst_port", "coap_type", "coap_code",
		"uri_path", "frame_len", "device_id",
	})

	for rows.Next() {
		var ts int64
		var label, ipSrc, ipDst, coapType, coapCode, uri, dev *string
		var dropped *bool
		var usp, udp, frameLen *int
		if err := rows.Scan(
			&ts, &label, &dropped, &ipSrc, &ipDst,
			&usp, &udp, &coapType, &coapCode,
			&uri, &frameLen, &dev,
		); err != nil {
			return // partial CSV already streamed; nothing more to do
		}
		_ = cw.Write([]string{
			csvTime(ts), strOf(label), boolOf(dropped), strOf(ipSrc), strOf(ipDst),
			intOf(usp), intOf(udp), strOf(coapType), strOf(coapCode),
			strOf(uri), intOf(frameLen), strOf(dev),
		})
	}
}

// handleClassificationsCSV serves GET /api/classifications.csv — LLM windows
// (honouring the same filters as /api/classifications) as a downloadable CSV.
func (h *handler) handleClassificationsCSV(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	where, args := classificationWhere(r.URL.Query())

	sql := fmt.Sprintf(`
		SELECT window_start_ns, window_end_ns, packet_count,
		       llm_label, heuristic_label, latency_ms, model_name, raw_response
		FROM llm_classifications %s
		ORDER BY window_start_ns DESC
		LIMIT %d`, where, csvRowCap)

	rows, err := h.pool.Query(ctx, sql, args...)
	if err != nil {
		jsonError(w, "query error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="classifications.csv"`)
	cw := csv.NewWriter(w)
	defer cw.Flush()

	// Columns mirror the Q3 panel (LLM label, heuristic, match, affected,
	// explanation, latency) plus export extras (window_end, model, raw_response).
	// No confidence column: the deployed model emits none (the UI shows "—" too).
	_ = cw.Write([]string{
		"window_start_utc", "window_end_utc", "packet_count",
		"llm_label", "heuristic_label", "match", "affected",
		"explanation", "latency_ms", "model_name", "raw_response",
	})

	for rows.Next() {
		var startNS, endNS int64
		var packetCount int
		var llmLabel, modelName string
		var heuristic, raw *string
		var latency *int
		if err := rows.Scan(
			&startNS, &endNS, &packetCount,
			&llmLabel, &heuristic, &latency, &modelName, &raw,
		); err != nil {
			return
		}
		_ = cw.Write([]string{
			csvTime(startNS), csvTime(endNS), strconv.Itoa(packetCount),
			llmLabel, strOf(heuristic), deriveMatch(llmLabel, heuristic), deriveAffected(llmLabel),
			extractExplanation(raw), intOf(latency), modelName, strOf(raw),
		})
	}
}
