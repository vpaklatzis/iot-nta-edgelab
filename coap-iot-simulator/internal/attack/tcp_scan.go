// Package attack — TCP / network scan simulator.
//
// Publishes synthetic SYN-probe packet envelopes to the dashboard ingest topic, simulating a
// horizontal TCP / port scan (masscan, or the Mirai loader's telnet sweep). One source fans SYN
// probes out to many victim hosts on one or a few service ports, carrying no payload — the signature
// the dashboard's TCP <FLOW_SUMMARY> reads as fanout=HIGH / probe=HIGH / data=LOW. It mirrors the
// mqtt_flood.go direct-publish pattern and reuses the mqttEnvelope schema (TCP fields populated,
// MQTT/CoAP fields left zero), so it bypasses the CoAP UDP gateway exactly like the MQTT attacks do.
package attack

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math/rand"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	pahomqtt "github.com/eclipse/paho.mqtt.golang"

	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/rngutil"
)

const scanTopic = "iot/coap/traffic/scan"

// TCPScan publishes simulated TCP/port-scan envelopes to the broker.
type TCPScan struct {
	cfg     *config.Config
	verbose bool
	sent    atomic.Int64
}

// NewTCPScan creates a new TCP scan simulator.
func NewTCPScan(cfg *config.Config, verbose bool) *TCPScan {
	return &TCPScan{cfg: cfg, verbose: verbose}
}

// Sent returns the total number of envelopes published.
func (s *TCPScan) Sent() int64 { return s.sent.Load() }

// Run connects to the broker and sweeps SYN probes across the target subnet for the configured
// duration, then returns.
func (s *TCPScan) Run(ctx context.Context) error {
	scanCtx, cancel := context.WithTimeout(ctx, s.cfg.ScanDuration)
	defer cancel()

	opts := pahomqtt.NewClientOptions().
		AddBroker(s.cfg.MQTTBroker).
		SetClientID(fmt.Sprintf("tcp-scan-%d", time.Now().UnixNano()%10000)).
		SetAutoReconnect(true).
		SetCleanSession(true)

	client := pahomqtt.NewClient(opts)
	if token := client.Connect(); token.Wait() && token.Error() != nil {
		return fmt.Errorf("mqtt connect: %w", token.Error())
	}
	defer client.Disconnect(500)

	ports := parsePorts(s.cfg.ScanPorts)
	targets := s.cfg.ScanTargets
	if targets < 1 || targets > 254 {
		targets = 254
	}
	rate := s.cfg.ScanRate
	if rate < 1 {
		rate = 1
	}

	log.Printf("[TCPScan] broker=%s | src=%s | subnet=%s.0/24 | ports=%v | rate=%d probes/s | targets=%d | duration=%s",
		s.cfg.MQTTBroker, s.cfg.ScanSrcIP, s.cfg.ScanTargetSubnet, ports, rate, targets, s.cfg.ScanDuration)

	ticker := time.NewTicker(time.Second / time.Duration(rate))
	defer ticker.Stop()
	rng := rand.New(rand.NewSource(rngutil.DeriveSeed(s.cfg.Seed, 300)))

	for {
		select {
		case <-scanCtx.Done():
			log.Printf("[TCPScan] Done. Total envelopes published: %d", s.sent.Load())
			return nil
		case <-ticker.C:
			dstIP := fmt.Sprintf("%s.%d", s.cfg.ScanTargetSubnet, rng.Intn(targets)+1)
			port := ports[rng.Intn(len(ports))]
			srcPort := 40000 + rng.Intn(20000)

			// SYN probe: scanner -> victim:port, no payload.
			s.publish(client, buildTCPEnvelope(s.cfg.ScanSrcIP, dstIP, srcPort, port, "0x0002", 54, 0, false, "TCP Scan", "tcp-scan"))

			// Reply leg: a fraction of hosts/ports are open (SYN-ACK), the rest closed (RST). Keeps
			// the window's flag mix realistic while SYN-only stays the dominant signal (probe=HIGH).
			if rng.Float64() < s.cfg.ScanOpenRatio {
				s.publish(client, buildTCPEnvelope(dstIP, s.cfg.ScanSrcIP, port, srcPort, "0x0012", 58, 0, false, "TCP Scan", "tcp-scan"))
			} else {
				s.publish(client, buildTCPEnvelope(dstIP, s.cfg.ScanSrcIP, port, srcPort, "0x0004", 54, 0, false, "TCP Scan", "tcp-scan"))
			}
		}
	}
}

func (s *TCPScan) publish(client pahomqtt.Client, env mqttEnvelope) {
	payload, _ := json.Marshal(env)
	client.Publish(scanTopic, 0, false, payload)
	if s.sent.Add(1)%500 == 0 && s.verbose {
		log.Printf("[TCPScan] Published %d envelopes", s.sent.Load())
	}
}

// buildTCPEnvelope constructs a synthetic non-MQTT TCP packet envelope (MQTT/CoAP fields left zero),
// shared by the TCP-scan and Telnet-brute-force generators. telnet=true adds the telnet application
// layer to the protocol stack (so the formatter renders <TCP:Telnet> and counts it as data).
func buildTCPEnvelope(srcIP, dstIP string, srcPort, dstPort int, flags string, frameLen, tcpLen int, telnet bool, label, device string) mqttEnvelope {
	now := time.Now()
	proto := "eth:ethertype:ip:tcp"
	if telnet {
		proto = "eth:ethertype:ip:tcp:telnet"
	}
	return mqttEnvelope{
		TimestampNS:    now.UnixNano(),
		TimestampHuman: now.Format("Jan 02, 2006 15:04:05.000000000 MST"),
		Protocols:      proto,
		EthSrc:         "aa:bb:cc:dd:ee:ff",
		EthDst:         "ff:ee:dd:cc:bb:aa",
		IPSrc:          srcIP,
		IPDst:          dstIP,
		IPFlags:        "0x02",
		IPTTL:          64,
		IPProto:        6, // TCP
		IPChecksum:     "0x0000",
		TCPSrcPort:     srcPort,
		TCPDstPort:     dstPort,
		TCPFlags:       flags,
		FrameLen:       frameLen,
		TCPLen:         tcpLen,
		Label:          label,
		DeviceID:       device,
	}
}

// parsePorts parses a comma-separated port list (e.g. "23,2323"); falls back to {23, 2323} when the
// input is empty or has no valid port.
func parsePorts(csv string) []int {
	var out []int
	for _, tok := range strings.Split(csv, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(tok)); err == nil && n > 0 && n < 65536 {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		out = []int{23, 2323}
	}
	return out
}
