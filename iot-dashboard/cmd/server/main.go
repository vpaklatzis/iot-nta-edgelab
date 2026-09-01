// Command server is the IoT Dashboard backend.
//
// It subscribes to the coap-mqtt-gateway MQTT stream, inserts packets into
// TimescaleDB in high-throughput batches, and exposes a REST API + React SPA.
//
// Configuration is provided via environment variables:
//
//	HTTP_ADDR          HTTP listen address (default ":8080")
//	DATABASE_URL       TimescaleDB connection string
//	MQTT_BROKER        MQTT broker URL (default "tcp://localhost:1883")
//	MQTT_CLIENT_ID     MQTT client ID (default "iot-dashboard")
//	MQTT_USERNAME      Optional MQTT username
//	MQTT_PASSWORD      Optional MQTT password
//	MQTT_TOPIC_FILTER  MQTT topic wildcard (default "iot/coap/traffic/#")
//	BATCH_SIZE         Max packets per DB insert (default 500)
//	BATCH_INTERVAL     DB flush interval, e.g. "100ms" (default "100ms")
//	STATIC_DIR        Path to compiled frontend (default "/app/frontend/dist")
//	LLM_ENABLED       Enable the background window classifier (default false). Despite its legacy
//	                  name, this gates both the LLM and GB backends.
//	CLASSIFIER_BACKEND Inference backend: "llm" (default) or "gb".
//	GB_CLASSIFIER_URL Base URL for the GB sidecar (default "http://gb-classifier:8090").
//	VERBOSE            Set to "true" for debug logging
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"iot-dashboard/internal/api"
	"iot-dashboard/internal/classify"
	"iot-dashboard/internal/config"
	"iot-dashboard/internal/db"
	"iot-dashboard/internal/ingest"
)

func main() {
	cfg := configFromEnv()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ── Database ──────────────────────────────────────────────────────────────
	database, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("DB: %v", err)
	}
	defer database.Close()

	var background sync.WaitGroup

	// ── MQTT Ingestor ─────────────────────────────────────────────────────────
	sub, err := ingest.NewSubscriber(cfg, database)
	if err != nil {
		log.Fatalf("Ingest: %v", err)
	}
	background.Add(1)
	go func() {
		defer background.Done()
		sub.Run(ctx)
	}()

	// ── Window Classifier ────────────────────────────────────────────────────
	if cfg.LLMEnabled {
		cls, err := classify.NewClassifier(cfg, database.Pool)
		if err != nil {
			log.Fatalf("Classifier: %v", err)
		}
		background.Add(1)
		go func() {
			defer background.Done()
			cls.Run(ctx)
		}()
	}

	// ── HTTP Server ───────────────────────────────────────────────────────────
	staticDir := env("STATIC_DIR", "/app/frontend/dist")
	handler := api.NewServer(ctx, database.Pool, staticDir)

	srv := &http.Server{
		Addr:         cfg.HTTPAddr,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("[HTTP] Listening on %s", cfg.HTTPAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP: %v", err)
		}
	}()

	// ── Graceful shutdown ─────────────────────────────────────────────────────
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	log.Println("Shutting down…")
	cancel()

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)

	backgroundDone := make(chan struct{})
	go func() {
		background.Wait()
		close(backgroundDone)
	}()
	select {
	case <-backgroundDone:
	case <-shutCtx.Done():
		log.Printf("Background shutdown timed out: %v", shutCtx.Err())
	}

	log.Printf("Done. Total packets inserted: %d", sub.TotalInserted())
}

func configFromEnv() *config.Config {
	ingestBatchSize := 500
	if v := env("BATCH_SIZE", ""); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			ingestBatchSize = n
		}
	}

	classifyBatchSize := 10
	if v := env("CLASSIFY_BATCH_SIZE", ""); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			classifyBatchSize = n
		}
	}

	return &config.Config{
		HTTPAddr:         env("HTTP_ADDR", ":8080"),
		DatabaseURL:      env("DATABASE_URL", "postgres://postgres:password@localhost:5432/iotdb?sslmode=disable"),
		MQTTBroker:       env("MQTT_BROKER", "tcp://localhost:1883"),
		MQTTClientID:     env("MQTT_CLIENT_ID", "iot-dashboard"),
		MQTTUsername:     env("MQTT_USERNAME", ""),
		MQTTPassword:     env("MQTT_PASSWORD", ""),
		MQTTTopicFilter:  env("MQTT_TOPIC_FILTER", "iot/coap/traffic/#"),
		MQTTDroppedTopic: env("MQTT_DROPPED_TOPIC", "iot/coap/dropped"),
		BatchSize:        ingestBatchSize,
		BatchInterval:    env("BATCH_INTERVAL", "100ms"),

		LLMBaseURL:        env("LLM_BASE_URL", "http://localhost:8080/v1"),
		LLMModel:          env("LLM_MODEL", "nemotron-nta"),
		LLMEnabled:        env("LLM_ENABLED", "") == "true",
		ClassifierBackend: strings.ToLower(strings.TrimSpace(env("CLASSIFIER_BACKEND", "llm"))),
		GBClassifierURL:   strings.TrimRight(strings.TrimSpace(env("GB_CLASSIFIER_URL", "http://gb-classifier:8090")), "/"),
		ClassifyInterval:  env("CLASSIFY_INTERVAL", "5s"),
		ClassifyBatchSize: classifyBatchSize,

		Verbose: env("VERBOSE", "") == "true",
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
