// Package filter provides an in-memory, concurrency-safe rule engine for
// controlling which CoAP packets the gateway forwards.
package filter

import "time"

// Action describes what the gateway should do when a rule matches.
type Action string

const (
	ActionBlock            Action = "block"
	ActionRateLimit        Action = "rate_limit"
	ActionRestrictResource Action = "restrict_resource"
	ActionClear            Action = "clear"
)

// FilterRule represents one active enforcement rule.
type FilterRule struct {
	Action     Action
	SourceIP   string    // for block / rate_limit rules
	Resource   string    // for restrict_resource rules
	MaxRPS     int       // max requests/second; 0 means unlimited
	ExpiresAt  time.Time // zero means never expires
	Confidence float64
	Reason     string
}

// Expired reports whether the rule has passed its TTL.
func (r FilterRule) Expired() bool {
	return !r.ExpiresAt.IsZero() && time.Now().After(r.ExpiresAt)
}

// Key returns the map key used in FilterManager.
func (r FilterRule) Key() string {
	if r.Resource != "" {
		return "res:" + r.Resource
	}
	return "ip:" + r.SourceIP
}
