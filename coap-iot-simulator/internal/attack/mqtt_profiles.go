package attack

import (
	"context"
	"math"
	"math/rand"
	"sync/atomic"
	"time"

	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/rngutil"
)

const (
	mqttMixConnectHeavy   = "connect-heavy"
	mqttMixTelemetryMixed = "telemetry-mixed"
	mqttPayloadSmall      = "small"
	mqttPayloadNormal     = "normal"
	mqttPayloadLarge      = "large"

	// Explicit robust-v3 campaign profiles are sized against the deployed
	// formatter's *overall* mean, which includes tiny packets and PING
	// keepalives. They remain within a physically defensible single Ethernet
	// frame/TCP-segment envelope. LARGE combined with a 60% tiny quota cannot
	// guarantee an overall >=500B mean across both message mixes at this cap;
	// the plan-wide property test marks that pair infeasible instead of hiding
	// it behind synthetic multi-kilobyte "packets".
	mqttCampaignSmallMin   = 48
	mqttCampaignSmallSpan  = 32 // 48..79B
	mqttCampaignNormalMin  = 480
	mqttCampaignNormalSpan = 20 // 480..499B
	mqttCampaignLargeMin   = 1200
	mqttCampaignLargeSpan  = 300 // 1200..1499B
)

func effectiveMQTTMix(cfg *config.Config, legacy string) string {
	if cfg.MQTTMessageMix != "" {
		return cfg.MQTTMessageMix
	}
	return legacy
}

func effectiveMQTTPayload(cfg *config.Config, legacy string) string {
	if cfg.MQTTPayloadProfile != "" {
		return cfg.MQTTPayloadProfile
	}
	return legacy
}

func effectiveMQTTTinyRatio(cfg *config.Config, label string) float64 {
	if cfg.MQTTTinyRatio >= 0 {
		return cfg.MQTTTinyRatio
	}
	if label == "MQTT Malformed Data" {
		return 0.6
	}
	return 0
}

func effectiveMQTTJitter(cfg *config.Config, legacy float64) float64 {
	if cfg.MQTTRateJitterSet {
		return cfg.MQTTRateJitter
	}
	return legacy
}

// mqttMessageType returns a label-independent message mix. CONNECT-heavy is
// intentionally 100% CONNECT to preserve the legacy flood generator exactly.
func mqttMessageType(rng *rand.Rand, mix string) string {
	if mix == mqttMixConnectHeavy {
		return "CONNECT"
	}
	switch r := rng.Float64(); {
	case r < 0.82:
		return "PUBLISH"
	case r < 0.92:
		return "PINGREQ"
	default:
		return "SUBSCRIBE"
	}
}

// mqttFrameLen materialises the requested representation-level payload regime.
// Keepalive frames stay protocol-correct at 2B and are excluded by the deployed
// formatter's malformed-tiny calculation.
func mqttFrameLen(rng *rand.Rand, msgType, profile string, tinyRatio float64) int {
	if msgType == "PINGREQ" || msgType == "PINGRESP" {
		return 2
	}
	if tinyRatio > 0 && rng.Float64() < tinyRatio {
		return 4 + rng.Intn(6)
	}
	switch profile {
	case mqttPayloadSmall:
		if msgType == "CONNECT" {
			return 39 + rng.Intn(3)
		}
		return 30 + rng.Intn(60)
	case mqttPayloadLarge:
		return 600 + rng.Intn(300)
	default: // normal; preserves the legacy benign PUBLISH/SUBSCRIBE sizes.
		if msgType == "SUBSCRIBE" {
			return 30 + rng.Intn(40)
		}
		if msgType == "CONNECT" {
			return 40 + rng.Intn(20)
		}
		return 50 + rng.Intn(400)
	}
}

// mqttTinyQuota is used only by explicit payload-profile campaigns.  A
// low-discrepancy quota keeps every sufficiently sized consecutive window
// close to the requested non-keepalive tiny ratio.  In particular, 5% stays
// below the deployed formatter's rounded 7% threshold at the plan's minimum
// 35 pkt/s. Omitted/legacy profiles retain mqttFrameLen's historical Bernoulli
// draw, including its exact RNG consumption.
type mqttTinyQuota struct {
	ratio float64
	phase float64
	next  atomic.Uint64
}

func newMQTTTinyQuota(ratio float64, seed int64) *mqttTinyQuota {
	// Use an independent deterministic phase without consuming any client's
	// message/payload RNG stream.
	bits := uint64(rngutil.DeriveSeed(seed, 0x4d515454))
	phase := float64(bits>>11) / float64(uint64(1)<<53)
	return &mqttTinyQuota{ratio: ratio, phase: phase}
}

func (q *mqttTinyQuota) take() bool {
	if q == nil || q.ratio <= 0 {
		return false
	}
	if q.ratio >= 1 {
		return true
	}
	i := q.next.Add(1) - 1
	before := math.Floor(float64(i)*q.ratio + q.phase)
	after := math.Floor(float64(i+1)*q.ratio + q.phase)
	return after > before
}

// mqttCampaignFrameLen materialises an explicit campaign profile. Tiny quota
// applies only to non-keepalives, matching the formatter's tiny calculation.
func mqttCampaignFrameLen(rng *rand.Rand, msgType, profile string, tiny *mqttTinyQuota) int {
	if msgType == "PINGREQ" || msgType == "PINGRESP" {
		return 2
	}
	if tiny.take() {
		return 4 + rng.Intn(6)
	}
	switch profile {
	case mqttPayloadSmall:
		return mqttCampaignSmallMin + rng.Intn(mqttCampaignSmallSpan)
	case mqttPayloadLarge:
		return mqttCampaignLargeMin + rng.Intn(mqttCampaignLargeSpan)
	default: // normal
		return mqttCampaignNormalMin + rng.Intn(mqttCampaignNormalSpan)
	}
}

// mqttClientRates apportions an aggregate packet rate without losing the
// integer remainder. The first remainder clients receive one additional pkt/s;
// a zero means that client should not be started when clients > aggregate.
func mqttClientRates(aggregate, clients int) []int {
	if clients <= 0 {
		return nil
	}
	rates := make([]int, clients)
	base, remainder := aggregate/clients, aggregate%clients
	for i := range rates {
		rates[i] = base
		if i < remainder {
			rates[i]++
		}
	}
	return rates
}

func mqttInterval(rng *rand.Rand, base time.Duration, jitter float64) time.Duration {
	if jitter <= 0 {
		return base
	}
	v := float64(base) * (1 + (rng.Float64()*2-1)*jitter)
	if min := float64(base) * 0.1; v < min {
		v = min
	}
	return time.Duration(v)
}

// mqttAbsolutePacer schedules each packet against the campaign's cumulative
// deadline instead of sleeping relative to the completion of the previous
// publish. Relative sub-millisecond timers cap a nominal 2,000 pkt/s client at
// roughly the host timer resolution. An absolute deadline lets the loop catch
// up after a late wake-up without changing the seeded jitter or envelope
// sequence.
type mqttAbsolutePacer struct {
	deadline time.Time
}

func newMQTTAbsolutePacer(start time.Time) *mqttAbsolutePacer {
	return &mqttAbsolutePacer{deadline: start}
}

// advance returns the wait until the next cumulative deadline. A non-positive
// result means the caller is behind schedule and should emit immediately.
func (p *mqttAbsolutePacer) advance(now time.Time, interval time.Duration) time.Duration {
	p.deadline = p.deadline.Add(interval)
	return p.deadline.Sub(now)
}

// wait blocks until the next cumulative deadline or context cancellation.
// It returns false only when the campaign has been cancelled.
func (p *mqttAbsolutePacer) wait(ctx context.Context, interval time.Duration) bool {
	delay := p.advance(time.Now(), interval)
	if delay <= 0 {
		select {
		case <-ctx.Done():
			return false
		default:
			return true
		}
	}

	timer := time.NewTimer(delay)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
