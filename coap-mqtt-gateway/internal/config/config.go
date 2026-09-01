// Package config holds the runtime configuration for the CoAP-MQTT gateway.
package config

// Config carries all parameters parsed from CLI flags.
type Config struct {
	// CoAP server
	ListenIP    string // IP the CoAP UDP server binds to
	ListenPort  int    // UDP port (default 5683)
	AdvertiseIP string // IP embedded in JSON envelopes (auto-detected if empty)

	// MQTT broker
	MQTTBroker      string // Broker URL, e.g. "tcp://localhost:1883"
	MQTTClientID    string // Client identifier
	MQTTUsername    string // Optional authentication
	MQTTPassword    string
	MQTTTopicPrefix string // Topic prefix, e.g. "iot/coap/traffic"
	MQTTQoS         byte   // 0, 1, or 2

	// Server identity (for simulated response metadata)
	ServerMAC string

	Verbose bool
}
