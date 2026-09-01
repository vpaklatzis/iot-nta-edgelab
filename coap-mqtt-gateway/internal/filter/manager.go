package filter

import (
	"log"
	"sync"
	"time"
)

// FilterManager holds active filtering rules and per-IP rate counters.
// All methods are safe for concurrent use.
type FilterManager struct {
	mu         sync.RWMutex
	rules      map[string]FilterRule // key: "ip:<addr>" or "res:<path>"
	countersMu sync.Mutex
	counters   map[string]*RateCounter // key: source IP
}

// New creates an empty FilterManager and starts the background expiry sweeper.
func New() *FilterManager {
	fm := &FilterManager{
		rules:    make(map[string]FilterRule),
		counters: make(map[string]*RateCounter),
	}
	go fm.sweepExpired()
	return fm
}

// Apply adds or replaces a filtering rule. A clear action removes the rule.
func (fm *FilterManager) Apply(rule FilterRule) {
	key := rule.Key()

	fm.mu.Lock()
	defer fm.mu.Unlock()

	if rule.Action == ActionClear {
		delete(fm.rules, key)
		log.Printf("[Filter] Rule cleared: %s", key)
		return
	}

	fm.rules[key] = rule
	log.Printf("[Filter] Rule applied: action=%s key=%s ttl=%s confidence=%.2f",
		rule.Action, key, time.Until(rule.ExpiresAt).Round(time.Second), rule.Confidence)
}

// ShouldAllow returns true if the packet should be forwarded.
// Check order: block → rate_limit → restrict_resource → allow.
func (fm *FilterManager) ShouldAllow(srcIP, resource string) bool {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	// IP-based block.
	if rule, ok := fm.rules["ip:"+srcIP]; ok && !rule.Expired() {
		if rule.Action == ActionBlock {
			return false
		}
		if rule.Action == ActionRateLimit {
			rc := fm.rateCounter(srcIP)
			if !rc.Allow(rule.MaxRPS) {
				return false
			}
		}
	}

	// Resource-based restriction.
	if resource != "" {
		if rule, ok := fm.rules["res:"+resource]; ok && !rule.Expired() {
			if rule.Action == ActionRestrictResource {
				return false
			}
		}
	}

	return true
}

// rateCounter returns (or creates) the RateCounter for srcIP.
// Counter creation has its own lock because ShouldAllow evaluates rules while
// holding fm.mu for reading, and multiple packets may arrive concurrently.
func (fm *FilterManager) rateCounter(srcIP string) *RateCounter {
	fm.countersMu.Lock()
	defer fm.countersMu.Unlock()

	if rc, ok := fm.counters[srcIP]; ok {
		return rc
	}
	rc := &RateCounter{}
	fm.counters[srcIP] = rc
	return rc
}

// sweepExpired removes rules whose TTL has elapsed. Runs every 30 seconds.
func (fm *FilterManager) sweepExpired() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		fm.mu.Lock()
		for key, rule := range fm.rules {
			if rule.Expired() {
				delete(fm.rules, key)
				log.Printf("[Filter] Rule expired and removed: %s", key)
			}
		}
		fm.mu.Unlock()
	}
}

// ActiveRules returns a snapshot of all non-expired rules (for logging/debug).
func (fm *FilterManager) ActiveRules() []FilterRule {
	fm.mu.RLock()
	defer fm.mu.RUnlock()
	out := make([]FilterRule, 0, len(fm.rules))
	for _, r := range fm.rules {
		if !r.Expired() {
			out = append(out, r)
		}
	}
	return out
}
