package filter

import (
	"sync"
	"time"
)

// RateCounter is a sliding-window rate limiter backed by a timestamp slice.
// It is safe for concurrent use.
type RateCounter struct {
	mu         sync.Mutex
	timestamps []time.Time
}

// Allow reports whether one more request is within maxRPS for the last second.
// It records the current request unconditionally before evaluating the limit.
func (rc *RateCounter) Allow(maxRPS int) bool {
	now := time.Now()
	cutoff := now.Add(-time.Second)

	rc.mu.Lock()
	defer rc.mu.Unlock()

	// Prune entries older than 1 second.
	i := 0
	for i < len(rc.timestamps) && rc.timestamps[i].Before(cutoff) {
		i++
	}
	rc.timestamps = append(rc.timestamps[i:], now)

	return len(rc.timestamps) <= maxRPS
}
