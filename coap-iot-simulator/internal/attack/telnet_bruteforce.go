// Package attack — Telnet brute-force simulator.
//
// Publishes synthetic TCP envelopes simulating the Mirai loader's Telnet credential brute force: one
// attacker hammering ONE victim on TCP/23 with repeated login sessions — a full handshake
// (SYN/SYN-ACK/ACK), PSH-ACK Telnet credential pushes, then a teardown, each session opened from a
// new ephemeral source port. This is the single-victim, payload-bearing counterpart to the
// fan-out TCP scan: the dashboard's TCP <FLOW_SUMMARY> reads it as fanout=LOW / data=HIGH /
// ports=SINGLE(23). Like tcp_scan.go it reuses the mqttEnvelope schema and bypasses the CoAP gateway.
package attack

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math/rand"
	"sync/atomic"
	"time"

	pahomqtt "github.com/eclipse/paho.mqtt.golang"

	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/rngutil"
)

const telnetTopic = "iot/coap/traffic/telnet"

// TelnetBruteForce publishes simulated Telnet brute-force envelopes to the broker.
type TelnetBruteForce struct {
	cfg     *config.Config
	verbose bool
	sent    atomic.Int64
}

// NewTelnetBruteForce creates a new Telnet brute-force simulator.
func NewTelnetBruteForce(cfg *config.Config, verbose bool) *TelnetBruteForce {
	return &TelnetBruteForce{cfg: cfg, verbose: verbose}
}

// Sent returns the total number of envelopes published.
func (b *TelnetBruteForce) Sent() int64 { return b.sent.Load() }

// Run connects to the broker and replays login-attempt sessions against the victim for the
// configured duration, then returns.
func (b *TelnetBruteForce) Run(ctx context.Context) error {
	bfCtx, cancel := context.WithTimeout(ctx, b.cfg.TelnetDuration)
	defer cancel()

	opts := pahomqtt.NewClientOptions().
		AddBroker(b.cfg.MQTTBroker).
		SetClientID(fmt.Sprintf("telnet-bf-%d", time.Now().UnixNano()%10000)).
		SetAutoReconnect(true).
		SetCleanSession(true)

	client := pahomqtt.NewClient(opts)
	if token := client.Connect(); token.Wait() && token.Error() != nil {
		return fmt.Errorf("mqtt connect: %w", token.Error())
	}
	defer client.Disconnect(500)

	rate := b.cfg.TelnetAttemptsPerSec
	if rate < 1 {
		rate = 1
	}

	log.Printf("[TelnetBF] broker=%s | attacker=%s | victim=%s:23 | attempts=%d/s | duration=%s",
		b.cfg.MQTTBroker, b.cfg.TelnetSrcIP, b.cfg.TelnetVictimIP, rate, b.cfg.TelnetDuration)

	ticker := time.NewTicker(time.Second / time.Duration(rate))
	defer ticker.Stop()
	rng := rand.New(rand.NewSource(rngutil.DeriveSeed(b.cfg.Seed, 400)))

	for {
		select {
		case <-bfCtx.Done():
			log.Printf("[TelnetBF] Done. Total envelopes published: %d", b.sent.Load())
			return nil
		case <-ticker.C:
			b.attempt(client, rng)
		}
	}
}

// attempt replays one failed Telnet login session: handshake, credential exchange, teardown. Each
// session opens from a fresh ephemeral source port — the brute-force reconnect tell.
func (b *TelnetBruteForce) attempt(client pahomqtt.Client, rng *rand.Rand) {
	srcPort := 40000 + rng.Intn(20000)
	atk, vic := b.cfg.TelnetSrcIP, b.cfg.TelnetVictimIP

	// 3-way handshake.
	b.publish(client, buildTCPEnvelope(atk, vic, srcPort, 23, "0x0002", 54, 0, false, "Telnet Brute Force", "telnet-bf")) // SYN
	b.publish(client, buildTCPEnvelope(vic, atk, 23, srcPort, "0x0012", 58, 0, false, "Telnet Brute Force", "telnet-bf")) // SYN-ACK
	b.publish(client, buildTCPEnvelope(atk, vic, srcPort, 23, "0x0010", 54, 0, false, "Telnet Brute Force", "telnet-bf")) // ACK

	// Telnet negotiation + credential push: login prompt, username, password, failure notice. PSH-ACK
	// frames carrying the telnet layer (the credential data the dataset's PSH-ACK telnet rows hold).
	prompt := 60 + rng.Intn(20)
	user := 60 + rng.Intn(40)
	pass := 60 + rng.Intn(60)
	b.publish(client, buildTCPEnvelope(vic, atk, 23, srcPort, "0x0018", prompt, prompt-54, true, "Telnet Brute Force", "telnet-bf")) // "login:"
	b.publish(client, buildTCPEnvelope(atk, vic, srcPort, 23, "0x0018", user, user-54, true, "Telnet Brute Force", "telnet-bf"))     // username
	b.publish(client, buildTCPEnvelope(atk, vic, srcPort, 23, "0x0018", pass, pass-54, true, "Telnet Brute Force", "telnet-bf"))     // password
	b.publish(client, buildTCPEnvelope(vic, atk, 23, srcPort, "0x0018", 70, 16, true, "Telnet Brute Force", "telnet-bf"))            // "Login incorrect"

	// Teardown — the attempt failed, so the loader closes and reconnects next tick from a new port.
	b.publish(client, buildTCPEnvelope(atk, vic, srcPort, 23, "0x0011", 54, 0, false, "Telnet Brute Force", "telnet-bf")) // FIN-ACK
	b.publish(client, buildTCPEnvelope(vic, atk, 23, srcPort, "0x0011", 54, 0, false, "Telnet Brute Force", "telnet-bf")) // FIN-ACK
}

func (b *TelnetBruteForce) publish(client pahomqtt.Client, env mqttEnvelope) {
	payload, _ := json.Marshal(env)
	client.Publish(telnetTopic, 0, false, payload)
	if b.sent.Add(1)%500 == 0 && b.verbose {
		log.Printf("[TelnetBF] Published %d envelopes", b.sent.Load())
	}
}
