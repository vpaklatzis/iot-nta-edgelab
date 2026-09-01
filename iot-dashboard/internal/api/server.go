// Package api wires up the HTTP server and REST endpoints.
package api

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
)

// NewServer returns an *http.ServeMux configured with all API routes
// and a static file handler for the frontend build artefacts.
//
// The server is designed to be embedded in an http.Server by the caller.
// ctx bounds the lifetime of the SSE broadcaster goroutine.
func NewServer(ctx context.Context, pool *pgxpool.Pool, staticDir string) http.Handler {
	h := &handler{pool: pool, hub: newEventHub()}
	go h.runStatsBroadcaster(ctx)

	mux := http.NewServeMux()

	// REST API endpoints
	mux.HandleFunc("GET /api/packets", h.handlePackets)
	mux.HandleFunc("GET /api/packets.csv", h.handlePacketsCSV)
	mux.HandleFunc("GET /api/stats", h.handleStats)
	mux.HandleFunc("GET /api/events", h.handleEvents)
	mux.HandleFunc("GET /api/health", h.handleHealth)
	mux.HandleFunc("GET /api/classifications", h.handleClassifications)
	mux.HandleFunc("GET /api/classifications.csv", h.handleClassificationsCSV)
	mux.HandleFunc("GET /api/classifications/stats", h.handleClassificationStats)

	// Serve the compiled React frontend from staticDir.
	// The SPA catch-all (any path not matched above) returns index.html
	// so client-side routing works correctly.
	fs := http.FileServer(http.Dir(staticDir))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Let the file server handle it; if the asset doesn't exist it
		// returns 404 which is fine for API misses, but for SPA routes
		// we serve index.html.
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, fmt.Sprintf("%s/index.html", staticDir))
	})
	mux.Handle("/assets/", fs)

	log.Printf("[API] Routes registered. Static dir: %s", staticDir)
	return withCORS(mux)
}

// withCORS adds permissive CORS headers for local development
// (Vite dev server on :5173 talking to Go backend on :8080).
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
