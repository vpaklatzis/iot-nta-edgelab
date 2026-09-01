package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMajorityUsesAttackPresence(t *testing.T) {
	tests := []struct {
		name   string
		counts map[string]int
		want   string
	}{
		{
			name:   "empty defaults benign",
			counts: map[string]int{},
			want:   "Benign",
		},
		{
			name:   "ordinary benign majority",
			counts: map[string]int{"Benign": 12, "Other": 2},
			want:   "Benign",
		},
		{
			name:   "decoy traffic cannot hide amplification",
			counts: map[string]int{"Benign": 100, "CoAP Amplification": 3},
			want:   "CoAP Amplification",
		},
		{
			name:   "most frequent attack class wins",
			counts: map[string]int{"Benign": 50, "MQTT DoS": 2, "MQTT Malformed Data": 7},
			want:   "MQTT Malformed Data",
		},
		{
			name:   "attack tie is deterministic",
			counts: map[string]int{"TCP Scan": 4, "Telnet Brute Force": 4},
			want:   "TCP Scan",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := majority(test.counts); got != test.want {
				t.Fatalf("majority(%v) = %q, want %q", test.counts, got, test.want)
			}
		})
	}
}

func TestWriteCaptureSummaryRedactsGroundTruthDiagnostics(t *testing.T) {
	var output bytes.Buffer
	writeCaptureSummary(
		&output,
		5,
		6,
		"/evidence/opaque.raw.jsonl",
		"opaque-scenario",
		map[string]int{"Benign": 2, "CoAP Amplification": 3},
		17,
		true,
	)

	want := "wrote 5/6 windows to /evidence/opaque.raw.jsonl | scenario=opaque-scenario\n"
	if got := output.String(); got != want {
		t.Fatalf("redacted summary = %q, want %q", got, want)
	}
	for _, forbidden := range []string{
		"GT", "heuristic", "Benign", "CoAP Amplification", "17",
	} {
		if strings.Contains(output.String(), forbidden) {
			t.Fatalf("redacted summary disclosed %q: %q", forbidden, output.String())
		}
	}
}

func TestWriteCaptureSummaryRetainsDiagnosticsByDefault(t *testing.T) {
	var output bytes.Buffer
	writeCaptureSummary(
		&output,
		5,
		6,
		"windows.jsonl",
		"coap",
		map[string]int{"CoAP Amplification": 5},
		2,
		false,
	)

	for _, required := range []string{
		"GT dist=", "CoAP Amplification", "GT!=heuristic: 2",
	} {
		if !strings.Contains(output.String(), required) {
			t.Fatalf("ordinary summary omitted %q: %q", required, output.String())
		}
	}
}
