package filter

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestManager() *FilterManager {
	return &FilterManager{
		rules:    make(map[string]FilterRule),
		counters: make(map[string]*RateCounter),
	}
}

func TestFilterManagerBlockAndClear(t *testing.T) {
	fm := newTestManager()
	const sourceIP = "192.0.2.10"

	fm.Apply(FilterRule{
		Action:    ActionBlock,
		SourceIP:  sourceIP,
		ExpiresAt: time.Now().Add(time.Minute),
	})

	if fm.ShouldAllow(sourceIP, "/sensors/temperature") {
		t.Fatal("blocked source was allowed")
	}
	if !fm.ShouldAllow("192.0.2.11", "/sensors/temperature") {
		t.Fatal("unmatched source was blocked")
	}

	fm.Apply(FilterRule{Action: ActionClear, SourceIP: sourceIP})
	if !fm.ShouldAllow(sourceIP, "/sensors/temperature") {
		t.Fatal("cleared source remained blocked")
	}
	if got := len(fm.ActiveRules()); got != 0 {
		t.Fatalf("ActiveRules() returned %d rules after clear, want 0", got)
	}
}

func TestFilterManagerRateLimit(t *testing.T) {
	fm := newTestManager()
	const sourceIP = "192.0.2.20"

	fm.Apply(FilterRule{
		Action:    ActionRateLimit,
		SourceIP:  sourceIP,
		MaxRPS:    2,
		ExpiresAt: time.Now().Add(time.Minute),
	})

	if !fm.ShouldAllow(sourceIP, "") {
		t.Fatal("first request was rate-limited")
	}
	if !fm.ShouldAllow(sourceIP, "") {
		t.Fatal("second request was rate-limited")
	}
	if fm.ShouldAllow(sourceIP, "") {
		t.Fatal("third request exceeded max_rps but was allowed")
	}
	if !fm.ShouldAllow("192.0.2.21", "") {
		t.Fatal("rate limit affected an unmatched source")
	}
}

func TestFilterManagerResourceRestriction(t *testing.T) {
	fm := newTestManager()
	const resource = "/sensors/pressure"

	fm.Apply(FilterRule{
		Action:    ActionRestrictResource,
		Resource:  resource,
		ExpiresAt: time.Now().Add(time.Minute),
	})

	if fm.ShouldAllow("192.0.2.30", resource) {
		t.Fatal("restricted resource was allowed")
	}
	if !fm.ShouldAllow("192.0.2.30", "/sensors/humidity") {
		t.Fatal("unmatched resource was blocked")
	}
}

func TestFilterManagerIgnoresExpiredRules(t *testing.T) {
	fm := newTestManager()
	const sourceIP = "192.0.2.40"

	fm.Apply(FilterRule{
		Action:    ActionBlock,
		SourceIP:  sourceIP,
		ExpiresAt: time.Now().Add(-time.Second),
	})

	if !fm.ShouldAllow(sourceIP, "") {
		t.Fatal("expired block rule was enforced")
	}
	if got := len(fm.ActiveRules()); got != 0 {
		t.Fatalf("ActiveRules() returned %d expired rules, want 0", got)
	}
}

func TestFilterManagerConcurrentRateLimitedAccess(t *testing.T) {
	fm := newTestManager()

	const (
		workers = 64
		calls   = 50
	)

	ips := make([]string, workers)
	for i := range ips {
		ips[i] = fmt.Sprintf("198.51.100.%d", i+1)
		fm.Apply(FilterRule{
			Action:    ActionRateLimit,
			SourceIP:  ips[i],
			MaxRPS:    calls,
			ExpiresAt: time.Now().Add(time.Minute),
		})
	}

	start := make(chan struct{})
	var denied atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for _, sourceIP := range ips {
		sourceIP := sourceIP
		go func() {
			defer wg.Done()
			<-start
			for range calls {
				if !fm.ShouldAllow(sourceIP, "") {
					denied.Add(1)
				}
			}
		}()
	}

	close(start)
	wg.Wait()

	if got := denied.Load(); got != 0 {
		t.Fatalf("concurrent access denied %d requests within configured limits", got)
	}

	fm.countersMu.Lock()
	gotCounters := len(fm.counters)
	fm.countersMu.Unlock()
	if gotCounters != workers {
		t.Fatalf("created %d rate counters, want %d", gotCounters, workers)
	}
}
