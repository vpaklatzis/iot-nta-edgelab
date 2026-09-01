package control

import (
	"math"
	"strings"
	"testing"
	"time"

	"coap-mqtt-gateway/internal/filter"
)

func TestApplyCommandRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		cmd  MitigateCommand
		want string
	}{
		{
			name: "low confidence",
			cmd:  MitigateCommand{Action: "block", SourceIP: "192.0.2.1", Confidence: 0.59},
			want: "confidence",
		},
		{
			name: "non-finite confidence",
			cmd:  MitigateCommand{Action: "block", SourceIP: "192.0.2.1", Confidence: math.NaN()},
			want: "confidence",
		},
		{
			name: "unknown action",
			cmd:  MitigateCommand{Action: "drop_everything", SourceIP: "192.0.2.1", Confidence: 0.90},
			want: "unsupported action",
		},
		{
			name: "block without source",
			cmd:  MitigateCommand{Action: "block", Confidence: 0.90},
			want: "requires source_ip",
		},
		{
			name: "rate limit without positive maximum",
			cmd:  MitigateCommand{Action: "rate_limit", SourceIP: "192.0.2.1", Confidence: 0.90},
			want: "max_rps",
		},
		{
			name: "restriction without resource",
			cmd:  MitigateCommand{Action: "restrict_resource", Confidence: 0.90},
			want: "requires resource",
		},
		{
			name: "clear without target",
			cmd:  MitigateCommand{Action: "clear", Confidence: 0.90},
			want: "requires source_ip or resource",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fm := filter.New()
			s := &Subscriber{fm: fm}
			_, err := s.applyCommand(tt.cmd, time.Unix(1_700_000_000, 0))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("applyCommand() error = %v, want substring %q", err, tt.want)
			}
			if got := fm.ActiveRules(); len(got) != 0 {
				t.Fatalf("rejected command installed %d rule(s): %+v", len(got), got)
			}
		})
	}
}

func TestApplyCommandInstallsRuleAndBuildsAck(t *testing.T) {
	fm := filter.New()
	s := &Subscriber{fm: fm}
	now := time.Now().UTC().Truncate(time.Second)

	ack, err := s.applyCommand(MitigateCommand{
		Action:     " block ",
		SourceIP:   " 192.0.2.20 ",
		TTLSeconds: 90,
		Confidence: 0.95,
		Reason:     "test",
	}, now)
	if err != nil {
		t.Fatalf("applyCommand() error: %v", err)
	}

	if fm.ShouldAllow("192.0.2.20", "/sensors/temperature") {
		t.Fatal("block rule did not deny the configured source")
	}
	if ack.Action != "block" || ack.SourceIP != "192.0.2.20" {
		t.Fatalf("unexpected ACK target: %+v", ack)
	}
	if ack.AppliedAt != now.Format(time.RFC3339) {
		t.Fatalf("AppliedAt = %q, want %q", ack.AppliedAt, now.Format(time.RFC3339))
	}
	wantExpiry := now.Add(90 * time.Second).Format(time.RFC3339)
	if ack.ExpiresAt != wantExpiry {
		t.Fatalf("ExpiresAt = %q, want %q", ack.ExpiresAt, wantExpiry)
	}
}

func TestApplyClearRemovesRuleAndBuildsAck(t *testing.T) {
	fm := filter.New()
	s := &Subscriber{fm: fm}
	now := time.Now().UTC().Truncate(time.Second)

	_, err := s.applyCommand(MitigateCommand{
		Action:     "block",
		SourceIP:   "192.0.2.30",
		TTLSeconds: 300,
		Confidence: 0.90,
	}, now)
	if err != nil {
		t.Fatalf("install block rule: %v", err)
	}

	ack, err := s.applyCommand(MitigateCommand{
		Action:     "clear",
		SourceIP:   "192.0.2.30",
		Confidence: 0.90,
	}, now.Add(time.Second))
	if err != nil {
		t.Fatalf("clear rule: %v", err)
	}
	if !fm.ShouldAllow("192.0.2.30", "/sensors/temperature") {
		t.Fatal("clear command did not remove the block rule")
	}
	if ack.Action != "clear" || ack.ExpiresAt != "" {
		t.Fatalf("unexpected clear ACK: %+v", ack)
	}
}
