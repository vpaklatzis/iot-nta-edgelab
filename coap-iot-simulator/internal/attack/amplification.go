// Package attack simulates a CoAP Amplification attack as observed in the
// GothamDataset2025.
//
// Attack mechanics (RFC 7252 §12):
//   - Attacker sends small CoAP multicast/unicast GET /.well-known/core with a
//     spoofed source IP set to the victim's address.
//   - Every CoAP reflector (server with discovery resources) replies with a
//     large resource-directory payload *to the victim*.
//   - The asymmetry between small request and large response creates the
//     amplification factor (typically 5–10×).
//
// Simulation approach:
//   - N reflector goroutines each hold a UDP connection to victim:5683.
//   - They continuously transmit CoAP NON 2.05 Content packets carrying a
//     realistic .well-known/core payload at the configured aggregate rate.
//   - The CSV logger records each packet with the spoofed reflector IP, port
//     5683 on both sides, ip.flags=0x00, and TTL=251 — matching the dataset.
package attack

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"time"

	"coap-iot-simulator/internal/coap"
	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/logger"
	"coap-iot-simulator/internal/rngutil"
)

// ethOverhead is Ethernet (14) + IP (20) + UDP (8).
const ethOverhead = 42

// discoveryPayloads are representative .well-known/core response bodies.
// Real reflectors return their full resource directory; we rotate a few
// realistic payloads to vary frame lengths slightly.
var discoveryPayloads = []string{
	`</sensors/temperature>;rt="iot.sensor";ct=0,</sensors/humidity>;rt="iot.sensor";ct=0`,
	`</sensors/pressure>;rt="iot.sensor";ct=0,</sensors/motion>;rt="iot.sensor";ct=0`,
	`</iot/v1/sensors>;rt="iot.device";ct=50,</iot/v1/actuators>;rt="iot.device";ct=50`,
	`</coap/v1/res>;rt="core.rd";ct=40,</coap/v1/res/lookup>;rt="core.rd-lookup-res";ct=40`,
	`</ps>;rt="core.ps";ct=50,</ps/CO2>;rt="iot.sensor.co2";ct=0,</ps/temp>;rt="iot.sensor.temperature";ct=0`,
}

// ampPayload returns a reflection response body of varied size so attack frame
// lengths overlap the benign bulk/firmware range (~60–1200 B) instead of being a
// fixed ~130 B tell. Half are short canned RD bodies; half are large RD dumps.
func ampPayload(rng *rand.Rand, profile string) []byte {
	if profile == "" {
		profile = "mixed"
	}
	if profile == "small" || (profile == "mixed" && rng.Float64() < 0.5) {
		return []byte(discoveryPayloads[rng.Intn(len(discoveryPayloads))])
	}
	var n int
	if profile == "large" {
		n = 600 + rng.Intn(600)
	} else {
		n = 200 + rng.Intn(1000)
	}
	var b strings.Builder
	for b.Len() < n {
		fmt.Fprintf(&b, `</s/%d>;rt="iot.sensor";ct=0,`, rng.Intn(1000))
	}
	return []byte(b.String()[:n])
}

// jitterDur scales d by a uniform factor in [1-frac, 1+frac] (floored at 10%).
func jitterDur(rng *rand.Rand, d time.Duration, frac float64) time.Duration {
	if frac <= 0 {
		return d
	}
	v := float64(d) * (1 + (rng.Float64()*2-1)*frac)
	if min := float64(d) * 0.1; v < min {
		v = min
	}
	return time.Duration(v)
}

// Amplification simulates the network-level CoAP Amplification attack.
type Amplification struct {
	cfg     *config.Config
	log     *logger.Logger
	verbose bool
}

// New returns an Amplification ready to run.
func New(cfg *config.Config, l *logger.Logger, verbose bool) *Amplification {
	return &Amplification{cfg: cfg, log: l, verbose: verbose}
}

// Run spawns NumReflectors goroutines and drives the attack burst until ctx
// is cancelled (normally via a WithTimeout wrapping AttackDuration).
func (a *Amplification) Run(ctx context.Context) error {
	ratePerReflector := a.cfg.AttackRate / a.cfg.NumReflectors
	if ratePerReflector < 1 {
		ratePerReflector = 1
	}

	log.Printf("[Attack] Starting CoAP Amplification: %d reflectors × %d pkt/s = ~%d pkt/s → %s:%d for %s",
		a.cfg.NumReflectors, ratePerReflector, a.cfg.AttackRate,
		a.cfg.VictimIP, a.cfg.VictimPort, a.cfg.AttackDuration)
	log.Printf("[Attack] profile payload=%s seed=%d (source-port diversity uses %d real reflector sockets)",
		a.cfg.CoAPPayloadProfile, a.cfg.Seed, a.cfg.NumReflectors)

	// Source-IP cardinality: draw reflector IPs from a pool whose size can be
	// independent of (and smaller than) NumReflectors — so positives range from a
	// classic single-reflector amp (pool=1) to a large distributed pool. This
	// makes "many distinct sources => attack" no longer sufficient; the invariant
	// is the reflection asymmetry (responses to one victim with no matching request).
	pool := a.cfg.SourcePoolSize
	if pool <= 0 || pool > a.cfg.NumReflectors {
		pool = a.cfg.NumReflectors
	}
	if pool > 253 {
		pool = 253
	}

	var wg sync.WaitGroup
	for i := 0; i < a.cfg.NumReflectors; i++ {
		wg.Add(1)
		reflectorIdx := i
		reflectorIP := fmt.Sprintf("192.168.0.%d", (reflectorIdx%pool)+1)
		go func() {
			defer wg.Done()
			a.reflector(ctx, reflectorIdx, reflectorIP, ratePerReflector)
		}()
	}

	wg.Wait()
	log.Printf("[Attack] Burst complete")
	return nil
}

// reflector is a single simulated CoAP reflector goroutine. It emits CoAP NON
// 2.05 responses to the victim (no matching request) at a jittered rate with
// optional packet loss; reflectorIP is its (possibly shared) spoofed source.
func (a *Amplification) reflector(ctx context.Context, idx int, reflectorIP string, rate int) {
	rng := rand.New(rand.NewSource(rngutil.DeriveSeed(a.cfg.Seed, uint64(1000+idx))))
	target := net.JoinHostPort(a.cfg.VictimIP, fmt.Sprintf("%d", a.cfg.VictimPort))
	conn, err := net.Dial("udp4", target)
	if err != nil {
		log.Printf("[Reflector %d] dial error: %v", idx, err)
		return
	}
	defer conn.Close()

	reflectorMAC := fmt.Sprintf("0c:03:36:%02x:%02x:%02x",
		idx+1, rng.Intn(256), rng.Intn(256))
	victimMAC := fmt.Sprintf("02:42:%02x:%02x:%02x:%02x",
		rng.Intn(256), rng.Intn(256), rng.Intn(256), rng.Intn(256))

	interval := time.Second / time.Duration(rate)
	if interval < time.Microsecond {
		interval = time.Microsecond
	}

	var msgID uint16
	var obsSeq uint32
	token := []byte{byte(idx & 0xff), byte(rng.Intn(256))}

	// RFC 7641 Observe amplification: send ONE genuine registration GET (Observe=0) up front — the
	// subscription that legitimately solicits the notification stream below. The responses are then
	// genuinely SOLICITED (a real prior request exists), so the unsolicited-response asymmetry is
	// absent by construction; the (spoofed) subscriber is the victim, so the notifications flood it.
	if a.cfg.AmpObserve {
		msgID++
		reg := coap.NewObserveRegister(msgID, token, ".well-known", "core").Encode()
		_, _ = conn.Write(reg)
		a.log.Log(logger.Packet{
			Timestamp:  time.Now(),
			FrameLen:   ethOverhead + len(reg),
			Protocols:  "eth:ethertype:ip:udp:coap",
			EthSrc:     victimMAC,
			EthDst:     reflectorMAC,
			IPSrc:      a.cfg.VictimIP, // spoofed subscriber = victim
			IPDst:      reflectorIP,
			IPFlags:    "0x00",
			IPTTL:      64,
			IPProto:    17,
			IPChecksum: fmt.Sprintf("0x%04x", rng.Intn(0xFFFF)),
			UDPSrcPort: a.cfg.VictimPort,
			UDPDstPort: 5683,
			Label:      "CoAP Amplification",
			CoAPType:   "NON",
			CoAPCode:   "0.01",
		})
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// Variable rate: occasionally skip a send (packet loss / bursty timing).
		if a.cfg.PacketLossProb <= 0 || rng.Float64() >= a.cfg.PacketLossProb {
			// Paired-decoy evasion: optionally emit a small spoofed request leg
			// just before the large response, so the window shows matched REQ/RESP pairs
			// that mask the unsolicited-response asymmetry the detectors key on. The request
			// is a NON POST so the live gateway records it without auto-replying; it is tiny
			// and the response is large, so the amplification (byte asymmetry) is preserved.
			if a.cfg.AmpDecoyRatio > 0 && rng.Float64() < a.cfg.AmpDecoyRatio {
				msgID++
				decoy := coap.NewNONPOSTRequest(msgID, nil, ".well-known", "core").Encode()
				_, _ = conn.Write(decoy)
				a.log.Log(logger.Packet{
					Timestamp:  time.Now(),
					FrameLen:   ethOverhead + len(decoy),
					Protocols:  "eth:ethertype:ip:udp:coap",
					EthSrc:     victimMAC,
					EthDst:     reflectorMAC,
					IPSrc:      a.cfg.VictimIP, // spoofed: the request leg appears to come FROM the victim
					IPDst:      reflectorIP,
					IPFlags:    "0x00",
					IPTTL:      64,
					IPProto:    17,
					IPChecksum: fmt.Sprintf("0x%04x", rng.Intn(0xFFFF)),
					UDPSrcPort: a.cfg.VictimPort, // victim's ephemeral/CoAP port
					UDPDstPort: 5683,             // reflector CoAP service port
					Label:      "CoAP Amplification",
					CoAPType:   "NON",
					CoAPCode:   "0.02",
				})
			}
			msgID++
			var raw []byte
			if a.cfg.AmpObserve {
				// Observe NOTIFICATION (2.05 + Observe=seq), solicited by the registration above.
				obsSeq++
				raw = coap.NewObserveNotification(msgID, token, obsSeq, ampPayload(rng, a.cfg.CoAPPayloadProfile)).Encode()
			} else {
				raw = coap.NewNONResponse(msgID, ampPayload(rng, a.cfg.CoAPPayloadProfile)).Encode()
			}
			_, _ = conn.Write(raw)
			a.log.Log(logger.Packet{
				Timestamp:  time.Now(),
				FrameLen:   ethOverhead + len(raw),
				Protocols:  "eth:ethertype:ip:udp:coap",
				EthSrc:     reflectorMAC,
				EthDst:     victimMAC,
				IPSrc:      reflectorIP,
				IPDst:      a.cfg.VictimIP,
				IPFlags:    "0x00",
				IPTTL:      251,
				IPProto:    17,
				IPChecksum: fmt.Sprintf("0x%04x", rng.Intn(0xFFFF)),
				UDPSrcPort: 5683, // reflector CoAP service port (realistic; not a class tell)
				UDPDstPort: a.cfg.VictimPort,
				Label:      "CoAP Amplification",
				CoAPType:   "NON",
				CoAPCode:   "2.05",
			})
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(jitterDur(rng, interval, a.cfg.AttackRateJitter)):
		}
	}
}
