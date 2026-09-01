// Package gateway implements the CoAP UDP server that receives packets,
// wraps them in JSON envelopes, publishes them to MQTT, and optionally
// responds to CoAP GET requests with simulated sensor data.
package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"time"

	"coap-mqtt-gateway/internal/coap"
	"coap-mqtt-gateway/internal/config"
	"coap-mqtt-gateway/internal/envelope"
	"coap-mqtt-gateway/internal/filter"
	"coap-mqtt-gateway/internal/mqtt"
	"coap-mqtt-gateway/internal/sensors"
)

const topicDropped = "iot/coap/dropped"

// Server is the CoAP-to-MQTT bridge.
type Server struct {
	cfg         *config.Config
	publisher   *mqtt.Publisher
	fm          *filter.FilterManager
	listenIP    string
	listenPort  int
	advertiseIP string
	serverMAC   string
	verbose     bool
}

// New creates a gateway Server.
func New(cfg *config.Config, pub *mqtt.Publisher, fm *filter.FilterManager) *Server {
	mac := cfg.ServerMAC
	if mac == "" {
		mac = "02:42:82:75:d1:00"
	}
	return &Server{
		cfg:         cfg,
		publisher:   pub,
		fm:          fm,
		listenIP:    cfg.ListenIP,
		listenPort:  cfg.ListenPort,
		advertiseIP: cfg.AdvertiseIP,
		serverMAC:   mac,
		verbose:     cfg.Verbose,
	}
}

// Start begins listening for CoAP packets and blocks until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	addr := net.JoinHostPort(s.listenIP, fmt.Sprintf("%d", s.listenPort))
	conn, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return fmt.Errorf("gateway: listen %s: %w", addr, err)
	}
	defer conn.Close()

	log.Printf("[Gateway] CoAP server listening on %s", addr)
	log.Printf("[Gateway] Publishing to MQTT topic: %s/#", s.cfg.MQTTTopicPrefix)

	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	buf := make([]byte, 1500)
	for {
		n, remote, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("gateway: read: %w", err)
		}

		raw := make([]byte, n)
		copy(raw, buf[:n])
		receiveTime := time.Now()

		go s.handle(conn, remote, raw, receiveTime)
	}
}

func (s *Server) handle(conn net.PacketConn, remote net.Addr, raw []byte, receiveTime time.Time) {
	udpRemote := remote.(*net.UDPAddr)

	// Build the incoming packet envelope (also decodes CoAP).
	env, err := envelope.FromIncoming(raw, udpRemote, s.advertiseIP, s.listenPort, s.serverMAC, receiveTime)
	if err != nil {
		if s.verbose {
			log.Printf("[Gateway] Decode error from %s: %v", remote, err)
		}
		return
	}

	// Check active filter rules before forwarding.
	if !s.fm.ShouldAllow(udpRemote.IP.String(), env.CoAPURIPath) {
		if s.verbose {
			log.Printf("[Gateway] DROPPED %s:%d path=%s (filter rule active)",
				env.IPSrc, env.UDPSrcPort, env.CoAPURIPath)
		}
		// Publish dropped metadata so the dashboard retains visibility.
		if payload, err := json.Marshal(env); err == nil {
			_ = s.publisher.PublishRaw(topicDropped, payload)
		}
		return // silent drop — no CoAP response
	}

	if s.verbose {
		log.Printf("[Gateway] %s %s %s:%d → %s:%d  path=%s  label=%s",
			env.CoAPTypeName, env.CoAPCode,
			env.IPSrc, env.UDPSrcPort,
			env.IPDst, env.UDPDstPort,
			env.CoAPURIPath, env.Label)
	}

	if err := s.publisher.Publish(env); err != nil {
		log.Printf("[Gateway] MQTT publish error: %v", err)
	}

	// If this is a GET request, respond with sensor data and publish the
	// response envelope too.
	msg, err := coap.Decode(raw)
	if err != nil || msg.Code != coap.CodeGET {
		return
	}

	reading := sensors.ReadingByPath(msg.URIPath())
	resp := coap.NewACKContent(msg.MessageID, msg.Token, []byte(reading))
	respRaw := resp.Encode()

	if _, err := conn.WriteTo(respRaw, remote); err != nil {
		return
	}

	sendTime := time.Now()
	respEnv := envelope.FromOutgoing(respRaw, udpRemote, s.advertiseIP, s.listenPort, s.serverMAC, sendTime)

	if s.verbose {
		log.Printf("[Gateway] Replied %s %s → %s:%d  payload=%q",
			respEnv.CoAPTypeName, respEnv.CoAPCode,
			respEnv.IPDst, respEnv.UDPDstPort, reading)
	}

	if err := s.publisher.Publish(respEnv); err != nil {
		log.Printf("[Gateway] MQTT publish error (response): %v", err)
	}
}
