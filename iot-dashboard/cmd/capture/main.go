// Command capture freezes a labeled window dataset for offline multi-model evaluation.
//
// It iterates the windows the live dashboard already classified (llm_classifications), reconstructs
// each window's EXACT model-input text from coap_packets via the same FormatFlowWindow the live path
// uses, derives a per-window ground-truth label from the simulator/gateway per-packet labels, and
// emits bare formatted-window JSONL compatible with the IoT-NTA-Edge replay harness:
//
//	{"idx":N,"messages":[{"role":"user","content":"<window text>"}],
//	 "meta":{"label":"<GT>","scenario":"...","window_start_ns":...,"n_packets":...,
//	         "n_attack_packets":...,"intensity":"stealth|low|mid|flood",
//	         "live_combined8":"<live llm_label>","heuristic":"<majority gateway label>"}}
//
// Usage: capture -scenario coap_chaos -out windows.jsonl [-db postgres://...]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/jackc/pgx/v5/pgxpool"

	"iot-dashboard/internal/classify"
)

func main() {
	dbURL := flag.String("db", "postgres://postgres:password@localhost:5432/iotdb?sslmode=disable", "DATABASE_URL")
	out := flag.String("out", "windows.jsonl", "output JSONL path")
	scenario := flag.String("scenario", "", "scenario tag stored in meta")
	minPackets := flag.Int("min-packets", 3, "skip windows with fewer packets (matches the live classifier)")
	rawFrom := flag.Int64("from-ns", 0, "raw-window mode: tile [from-ns,to-ns) into 2s windows (no llm_classifications dependency)")
	rawTo := flag.Int64("to-ns", 0, "raw-window mode: end of range")
	redactLabelSummary := flag.Bool(
		"redact-label-summary",
		false,
		"omit ground-truth distribution and heuristic-mismatch diagnostics from stderr",
	)
	flag.Parse()

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, *dbURL)
	if err != nil {
		fatal(err)
	}
	defer pool.Close()

	type win struct {
		s, e int64
		llm  string
		heur string
	}
	var wins []win

	if *rawFrom > 0 && *rawTo > 0 {
		// Raw-window mode: tile the time range into contiguous 2s windows directly from coap_packets,
		// independent of the live classifier (used to score arbitrary inserted traffic, e.g. Gotham).
		const windowNS = int64(2_000_000_000)
		for s := *rawFrom; s+windowNS <= *rawTo; s += windowNS {
			wins = append(wins, win{s: s, e: s + windowNS})
		}
		fmt.Fprintf(os.Stderr, "raw-window mode: %d windows over [%d,%d)\n", len(wins), *rawFrom, *rawTo)
	} else {
		rows, err := pool.Query(ctx, `
			SELECT window_start_ns, window_end_ns, llm_label, COALESCE(heuristic_label,'')
			FROM llm_classifications ORDER BY window_start_ns`)
		if err != nil {
			fatal(err)
		}
		for rows.Next() {
			var w win
			if err := rows.Scan(&w.s, &w.e, &w.llm, &w.heur); err != nil {
				fatal(err)
			}
			wins = append(wins, w)
		}
		rows.Close()
	}

	f, err := os.Create(*out)
	if err != nil {
		fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)

	idx, written, gtMismatch := 0, 0, 0
	dist := map[string]int{}
	for _, w := range wins {
		res, err := classify.CaptureWindow(ctx, pool, w.s, w.e)
		if err != nil {
			fatal(err)
		}
		if res.PacketCount < *minPackets {
			continue
		}
		gt := majority(res.LabelCounts)
		attack := res.PacketCount - res.LabelCounts["Benign"] - res.LabelCounts[""]
		if gt != w.heur && w.heur != "" {
			gtMismatch++ // sanity: our majority GT should equal the live heuristic_label
		}
		rec := map[string]any{
			"idx":      idx,
			"messages": []map[string]string{{"role": "user", "content": res.Text}},
			"meta": map[string]any{
				"label":            gt,
				"scenario":         *scenario,
				"window_start_ns":  w.s,
				"n_packets":        res.PacketCount,
				"n_attack_packets": attack,
				"intensity":        bucket(float64(attack) / 2.0),
				"live_combined8":   w.llm,
				"heuristic":        w.heur,
				"label_counts":     res.LabelCounts,
			},
		}
		if err := enc.Encode(rec); err != nil {
			fatal(err)
		}
		dist[gt]++
		idx++
		written++
	}
	writeCaptureSummary(
		os.Stderr, written, len(wins), *out, *scenario, dist, gtMismatch,
		*redactLabelSummary,
	)
}

func writeCaptureSummary(
	writer io.Writer,
	written int,
	total int,
	out string,
	scenario string,
	dist map[string]int,
	gtMismatch int,
	redactLabelSummary bool,
) {
	if redactLabelSummary {
		fmt.Fprintf(writer, "wrote %d/%d windows to %s | scenario=%s\n",
			written, total, out, scenario)
		return
	}
	fmt.Fprintf(writer, "wrote %d/%d windows to %s | scenario=%s | GT dist=%v | GT!=heuristic: %d\n",
		written, total, out, scenario, dist, gtMismatch)
}

// majority returns the live pipeline's attack-presence window label. If one or more attack labels
// occur, the most frequent attack class wins even when benign cover/decoy packets are the raw
// majority; otherwise the most frequent non-empty label wins. This mirrors Classifier.majorityLabel
// and prevents mixed stealth-amplification windows from being mislabeled Benign at capture time.
func majority(counts map[string]int) string {
	attackLabels := map[string]bool{
		"CoAP Amplification":  true,
		"MQTT DoS":            true,
		"MQTT Malformed Data": true,
		"TCP Scan":            true,
		"Telnet Brute Force":  true,
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic tie-break
	best, bestCount := "", -1
	bestAttack, bestAttackCount := "", -1
	for _, k := range keys {
		if k == "" {
			continue
		}
		if counts[k] > bestCount {
			best, bestCount = k, counts[k]
		}
		if attackLabels[k] && counts[k] > bestAttackCount {
			bestAttack, bestAttackCount = k, counts[k]
		}
	}
	if bestAttack != "" {
		return bestAttack
	}
	if best == "" {
		return "Benign"
	}
	return best
}

// bucket tags a window by attack-packet rate (pkts/s) for the chaos detection-vs-intensity breakdown.
func bucket(rate float64) string {
	switch {
	case rate < 1:
		return "benign"
	case rate < 50:
		return "stealth"
	case rate < 500:
		return "low"
	case rate < 5000:
		return "mid"
	default:
		return "flood"
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "capture error:", err)
	os.Exit(1)
}
