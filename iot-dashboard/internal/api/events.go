package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// eventHub fans a single server-side data feed out to every connected browser
// (Server-Sent Events). This replaces N browsers each polling /api/stats with
// one shared server loop that pushes near-real-time, so an attack surfaces in
// ~1s instead of up to a full client poll interval.
type eventHub struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

func newEventHub() *eventHub {
	return &eventHub{subs: make(map[chan []byte]struct{})}
}

func (hub *eventHub) add() chan []byte {
	ch := make(chan []byte, 8)
	hub.mu.Lock()
	hub.subs[ch] = struct{}{}
	hub.mu.Unlock()
	return ch
}

func (hub *eventHub) remove(ch chan []byte) {
	hub.mu.Lock()
	if _, ok := hub.subs[ch]; ok {
		delete(hub.subs, ch)
		close(ch)
	}
	hub.mu.Unlock()
}

func (hub *eventHub) count() int {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return len(hub.subs)
}

func (hub *eventHub) broadcast(msg []byte) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	for ch := range hub.subs {
		select {
		case ch <- msg:
		default: // drop for a slow consumer rather than block the whole hub
		}
	}
}

func sseEvent(event string, data []byte) []byte {
	return []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", event, data))
}

// runStatsBroadcaster pushes a `stats` event roughly every second while at
// least one client is connected (it skips the DB work when nobody is listening).
func (h *handler) runStatsBroadcaster(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if h.hub.count() == 0 {
				continue
			}
			s, err := h.computeStats(ctx)
			if err != nil {
				continue
			}
			if b, err := json.Marshal(s); err == nil {
				h.hub.broadcast(sseEvent("stats", b))
			}
		}
	}
}

// handleEvents serves GET /api/events as a Server-Sent Events stream.
func (h *handler) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		jsonError(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // tell reverse proxies not to buffer

	// The server's WriteTimeout would otherwise kill this long-lived response;
	// clear the write deadline for this connection only.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	ch := h.hub.add()
	defer h.hub.remove(ch)

	// Emit an immediate snapshot so the client doesn't wait for the first tick.
	if s, err := h.computeStats(r.Context()); err == nil {
		if b, err := json.Marshal(s); err == nil {
			if _, err := w.Write(sseEvent("stats", b)); err != nil {
				return
			}
			flusher.Flush()
		}
	}

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			if _, err := w.Write(msg); err != nil {
				return
			}
			flusher.Flush()
		case <-heartbeat.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
