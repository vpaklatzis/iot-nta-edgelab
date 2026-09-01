// Package config holds the runtime configuration for the IoT dashboard server.
package config

// Config carries all parameters parsed from environment variables or CLI flags.
type Config struct {
	// HTTP server
	HTTPAddr string // e.g. ":8080"

	// TimescaleDB
	DatabaseURL string // e.g. "postgres://user:pass@host:5432/dbname?sslmode=disable"

	// MQTT broker
	MQTTBroker       string // e.g. "tcp://localhost:1883"
	MQTTClientID     string
	MQTTUsername     string
	MQTTPassword     string
	MQTTTopicFilter  string // e.g. "iot/coap/traffic/#"
	MQTTDroppedTopic string // e.g. "iot/coap/dropped"

	// Ingest tuning
	BatchSize     int    // flush after this many packets
	BatchInterval string // flush after this duration, e.g. "100ms"

	// LLM classification
	LLMBaseURL string // OpenAI-compatible API base, e.g. "http://localhost:8080/v1"
	LLMModel   string // model name for the API request
	// LLMEnabled is the legacy master switch for the background window classifier. It gates both
	// the default LLM backend and the optional GB sidecar backend so existing deployments retain
	// their current enable/disable semantics.
	LLMEnabled bool
	// ClassifierBackend selects the inference implementation: "llm" (default) or "gb".
	ClassifierBackend string
	// GBClassifierURL is the base URL for the GB sidecar. The classifier posts to its /predict
	// endpoint when ClassifierBackend is "gb".
	GBClassifierURL   string
	ClassifyInterval  string // polling interval, e.g. "5s"
	ClassifyBatchSize int    // max windows per classification cycle

	Verbose bool
}
