// Command gateway runs a CoAP-to-MQTT bridge server.
//
// It receives CoAP UDP packets (both benign sensor traffic and amplification
// attack traffic), wraps each packet's full metadata in a JSON envelope, and
// publishes it to an MQTT broker. For CoAP GET requests it also responds
// with simulated sensor data, acting as a functional IoT gateway.
//
// Usage:
//
//	./gateway -listen-port 5683 -mqtt-broker tcp://localhost:1883 -verbose
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"coap-mqtt-gateway/internal/config"
	"coap-mqtt-gateway/internal/control"
	"coap-mqtt-gateway/internal/filter"
	"coap-mqtt-gateway/internal/gateway"
	"coap-mqtt-gateway/internal/mqtt"
)

func main() {
	cfg := &config.Config{}

	flag.StringVar(&cfg.ListenIP, "listen-ip", "127.0.0.1",
		"IP address the CoAP server binds to")
	flag.IntVar(&cfg.ListenPort, "listen-port", 5683,
		"UDP port the CoAP server listens on")

	flag.StringVar(&cfg.MQTTBroker, "mqtt-broker", "tcp://localhost:1883",
		"MQTT broker URL (tcp://host:port)")
	flag.StringVar(&cfg.MQTTClientID, "mqtt-client-id", "coap-mqtt-gw",
		"MQTT client identifier")
	flag.StringVar(&cfg.MQTTUsername, "mqtt-username", "",
		"MQTT username (optional)")
	flag.StringVar(&cfg.MQTTPassword, "mqtt-password", "",
		"MQTT password (optional)")
	flag.StringVar(&cfg.MQTTTopicPrefix, "mqtt-topic", "iot/coap/traffic",
		"MQTT topic prefix")

	var qos int
	flag.IntVar(&qos, "mqtt-qos", 1,
		"MQTT QoS level: 0 (fire-and-forget), 1 (at-least-once), 2 (exactly-once)")

	flag.StringVar(&cfg.AdvertiseIP, "advertise-ip", "",
		"IP used in JSON envelopes (auto-detected from first non-loopback interface if empty)")

	flag.BoolVar(&cfg.Verbose, "verbose", false,
		"Print per-packet debug lines to stdout")

	flag.Parse()

	if err := validate(cfg, qos); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		flag.Usage()
		os.Exit(1)
	}
	cfg.MQTTQoS = byte(qos)

	if cfg.AdvertiseIP == "" {
		ip, err := resolveLocalIP()
		if err != nil {
			log.Fatalf("Cannot detect local IP: %v (use -advertise-ip to set manually)", err)
		}
		cfg.AdvertiseIP = ip
	}
	log.Printf("[Gateway] Advertise IP: %s", cfg.AdvertiseIP)

	// Connect to MQTT broker.
	pub, err := mqtt.NewPublisher(cfg)
	if err != nil {
		log.Fatalf("MQTT: %v", err)
	}
	defer pub.Close()

	// Initialise the in-memory filter rule engine.
	fm := filter.New()

	// Subscribe to the control topic so the dashboard can push mitigation commands.
	ctrl, err := control.New(
		cfg.MQTTBroker,
		cfg.MQTTClientID+"-control",
		cfg.MQTTUsername,
		cfg.MQTTPassword,
		fm,
		pub,
	)
	if err != nil {
		log.Fatalf("Control subscriber: %v", err)
	}
	defer ctrl.Close()

	// Start the CoAP-to-MQTT gateway.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	srv := gateway.New(cfg, pub, fm)
	go func() {
		if err := srv.Start(ctx); err != nil {
			log.Fatalf("Gateway: %v", err)
		}
	}()

	<-sig
	log.Println("Shutdown signal received")
	cancel()
}

// resolveLocalIP returns the first non-loopback IPv4 address found on the host.
func resolveLocalIP() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.To4() != nil && !ip.IsLoopback() {
				return ip.String(), nil
			}
		}
	}
	return "", fmt.Errorf("no non-loopback IPv4 interface found")
}

func validate(cfg *config.Config, qos int) error {
	if cfg.ListenPort < 1 || cfg.ListenPort > 65535 {
		return fmt.Errorf("-listen-port must be in [1, 65535]")
	}
	if qos < 0 || qos > 2 {
		return fmt.Errorf("-mqtt-qos must be 0, 1, or 2")
	}
	if cfg.MQTTBroker == "" {
		return fmt.Errorf("-mqtt-broker is required")
	}
	return nil
}
