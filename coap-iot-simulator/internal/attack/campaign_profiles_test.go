package attack

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/rngutil"
)

func TestLegacyMQTTProfileDefaults(t *testing.T) {
	cfg := &config.Config{MQTTTinyRatio: -1}
	if got := effectiveMQTTMix(cfg, mqttMixConnectHeavy); got != mqttMixConnectHeavy {
		t.Fatalf("attack mix default = %q", got)
	}
	if got := effectiveMQTTMix(cfg, mqttMixTelemetryMixed); got != mqttMixTelemetryMixed {
		t.Fatalf("benign mix default = %q", got)
	}
	if got := effectiveMQTTPayload(cfg, mqttPayloadSmall); got != mqttPayloadSmall {
		t.Fatalf("attack payload default = %q", got)
	}
	if got := effectiveMQTTPayload(cfg, mqttPayloadNormal); got != mqttPayloadNormal {
		t.Fatalf("benign payload default = %q", got)
	}
	if got := effectiveMQTTTinyRatio(cfg, "MQTT Malformed Data"); got != 0.6 {
		t.Fatalf("malformed tiny default = %v", got)
	}
	for _, label := range []string{"Benign", "MQTT DoS"} {
		if got := effectiveMQTTTinyRatio(cfg, label); got != 0 {
			t.Fatalf("%s tiny default = %v", label, got)
		}
	}
	if got := effectiveMQTTJitter(cfg, 0); got != 0 {
		t.Fatalf("attack jitter default = %v", got)
	}
	if got := effectiveMQTTJitter(cfg, 0.3); got != 0.3 {
		t.Fatalf("benign jitter default = %v", got)
	}
	cfg.MQTTRateJitterSet = true
	cfg.MQTTRateJitter = 0
	if got := effectiveMQTTJitter(cfg, 0.3); got != 0 {
		t.Fatalf("explicit zero benign jitter = %v", got)
	}
}

func TestMQTTProfilesAreDeterministicAndBounded(t *testing.T) {
	sequence := func() []int {
		rng := rand.New(rand.NewSource(rngutil.DeriveSeed(42, 101)))
		out := make([]int, 0, 60)
		for i := 0; i < 20; i++ {
			msg := mqttMessageType(rng, mqttMixTelemetryMixed)
			out = append(out, mqttFrameLen(rng, msg, mqttPayloadLarge, 0.25))
		}
		return out
	}
	if a, b := sequence(), sequence(); !reflect.DeepEqual(a, b) {
		t.Fatalf("same campaign/client seed produced different profiles:\n%v\n%v", a, b)
	}

	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 100; i++ {
		if got := mqttFrameLen(rng, "CONNECT", mqttPayloadSmall, 0); got < 39 || got > 41 {
			t.Fatalf("legacy small CONNECT length = %d", got)
		}
		if got := mqttFrameLen(rng, "PUBLISH", mqttPayloadLarge, 0); got < 600 || got > 899 {
			t.Fatalf("large payload length = %d", got)
		}
		if got := mqttFrameLen(rng, "CONNECT", mqttPayloadNormal, 1); got < 4 || got > 9 {
			t.Fatalf("tiny payload length = %d", got)
		}
	}
	if got := mqttFrameLen(rng, "PINGREQ", mqttPayloadLarge, 1); got != 2 {
		t.Fatalf("keepalive length = %d, want protocol-correct 2", got)
	}
}

// legacyMQTTFrameLen is the pre-campaign implementation copied verbatim. It
// protects omitted profiles not just by range, but by output and RNG position.
func legacyMQTTFrameLen(rng *rand.Rand, msgType, profile string, tinyRatio float64) int {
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
	default:
		if msgType == "SUBSCRIBE" {
			return 30 + rng.Intn(40)
		}
		if msgType == "CONNECT" {
			return 40 + rng.Intn(20)
		}
		return 50 + rng.Intn(400)
	}
}

func TestOmittedMQTTPayloadProfilesRemainByteForByte(t *testing.T) {
	profiles := []string{mqttPayloadSmall, mqttPayloadNormal, mqttPayloadLarge}
	messages := []string{"CONNECT", "PUBLISH", "SUBSCRIBE", "PINGREQ", "PINGRESP"}
	ratios := []float64{0, 0.05, 0.15, 0.6, 1}
	for _, profile := range profiles {
		for _, msg := range messages {
			for _, ratio := range ratios {
				name := fmt.Sprintf("%s/%s/%.2f", profile, msg, ratio)
				t.Run(name, func(t *testing.T) {
					gotRNG := rand.New(rand.NewSource(8675309))
					wantRNG := rand.New(rand.NewSource(8675309))
					for i := 0; i < 1000; i++ {
						got := mqttFrameLen(gotRNG, msg, profile, ratio)
						want := legacyMQTTFrameLen(wantRNG, msg, profile, ratio)
						if got != want {
							t.Fatalf("item %d = %d, legacy = %d", i, got, want)
						}
					}
					if got, want := gotRNG.Int63(), wantRNG.Int63(); got != want {
						t.Fatalf("RNG position changed: next=%d, legacy next=%d", got, want)
					}
				})
			}
		}
	}
}

func formatterEquivalentMQTTTokens(lengths []int, messages []string) (payload, tiny, mix string) {
	sum, tinyCount, connectCount := 0, 0, 0
	for i, length := range lengths {
		sum += length
		msg := messages[i]
		if length < 10 && msg != "PINGREQ" && msg != "PINGRESP" {
			tinyCount++
		}
		if msg == "CONNECT" {
			connectCount++
		}
	}
	mean := int(math.Round(float64(sum) / float64(len(lengths))))
	payload = "NORMAL"
	if mean < 90 {
		payload = "SMALL"
	} else if mean >= 500 {
		payload = "LARGE"
	}
	tiny = "LOW"
	if int(math.Round(100*float64(tinyCount)/float64(len(lengths)))) >= 7 {
		tiny = "HIGH"
	}
	mix = "MIXED"
	if float64(connectCount)/float64(len(lengths)) > 0.6 {
		mix = "CONNECT-HEAVY"
	}
	return payload, tiny, mix
}

func TestExplicitMQTTPayloadRangesHaveAnalyticalFormatterMargin(t *testing.T) {
	profiles := []struct {
		name        string
		minimum     int
		maximum     int
		wantPayload string
	}{
		{mqttPayloadSmall, mqttCampaignSmallMin, mqttCampaignSmallMin + mqttCampaignSmallSpan - 1, "SMALL"},
		{mqttPayloadNormal, mqttCampaignNormalMin, mqttCampaignNormalMin + mqttCampaignNormalSpan - 1, "NORMAL"},
		{mqttPayloadLarge, mqttCampaignLargeMin, mqttCampaignLargeMin + mqttCampaignLargeSpan - 1, "LARGE"},
	}
	for _, profile := range profiles {
		for _, mix := range []string{mqttMixConnectHeavy, mqttMixTelemetryMixed} {
			for _, ratio := range []float64{0, 0.05, 0.15, 0.60} {
				name := fmt.Sprintf("%s/%s/%.2f", profile.name, mix, ratio)
				t.Run(name, func(t *testing.T) {
					// A 1000-packet analytical population gives telemetry-mixed
					// exactly its declared 10% PING keepalives. Round the tiny
					// population upward to make the lower-mean bound conservative.
					ping := 0
					if mix == mqttMixTelemetryMixed {
						ping = 100
					}
					nonKeepalive := 1000 - ping
					tinyCount := int(math.Ceil(float64(nonKeepalive) * ratio))
					ordinary := nonKeepalive - tinyCount
					minMean := float64(ping*2+tinyCount*4+ordinary*profile.minimum) / 1000
					maxMean := float64(ping*2+tinyCount*9+ordinary*profile.maximum) / 1000
					switch profile.wantPayload {
					case "SMALL":
						if maxMean >= 90 {
							t.Fatalf("worst upper mean %.2fB reaches NORMAL", maxMean)
						}
					case "NORMAL":
						if minMean < 90 || maxMean >= 500 {
							t.Fatalf("mean interval [%.2f, %.2f]B leaves NORMAL", minMean, maxMean)
						}
					case "LARGE":
						if ratio == 0.60 {
							if minMean >= 500 {
								t.Fatalf("large+0.60 unexpectedly has a guaranteed >=500B lower bound: %.2f", minMean)
							}
							t.Logf("INFEASIBLE plan pair: large+0.60 has only %.2fB guaranteed lower mean at <=1499B", minMean)
						} else if minMean < 500 {
							t.Fatalf("worst lower mean %.2fB leaves LARGE", minMean)
						}
					}
				})
			}
		}
	}
}

func TestExplicitMQTTCampaignsRenderAllPlanTokens(t *testing.T) {
	rates := []int{35, 90, 250, 2000}
	profiles := []struct{ profile, token string }{
		{mqttPayloadSmall, "SMALL"},
		{mqttPayloadNormal, "NORMAL"},
		{mqttPayloadLarge, "LARGE"},
	}
	ratios := []float64{0, 0.05, 0.15, 0.60}
	seeds := []int64{1, 42, 1729, 65537, 999983}
	for _, rate := range rates {
		for _, profile := range profiles {
			for _, mix := range []string{mqttMixConnectHeavy, mqttMixTelemetryMixed} {
				for _, ratio := range ratios {
					for _, seed := range seeds {
						name := fmt.Sprintf("r%d/%s/%s/t%.2f/s%d", rate, profile.profile, mix, ratio, seed)
						t.Run(name, func(t *testing.T) {
							rng := rand.New(rand.NewSource(seed))
							quota := newMQTTTinyQuota(ratio, seed)
							// Exercise the maximum planned 90 seconds as consecutive
							// formatter-sized two-second windows.
							infeasiblePayloadPair := profile.profile == mqttPayloadLarge && ratio == 0.60
							for window := 0; window < 45; window++ {
								lengths := make([]int, rate*2)
								messages := make([]string, rate*2)
								for i := range lengths {
									messages[i] = mqttMessageType(rng, mix)
									lengths[i] = mqttCampaignFrameLen(rng, messages[i], profile.profile, quota)
								}
								payloadToken, tinyToken, mixToken := formatterEquivalentMQTTTokens(lengths, messages)
								if !infeasiblePayloadPair && payloadToken != profile.token {
									t.Fatalf("window %d payload=%s, want %s", window, payloadToken, profile.token)
								}
								wantTiny := "LOW"
								if ratio >= 0.07 {
									wantTiny = "HIGH"
								}
								if tinyToken != wantTiny {
									t.Fatalf("window %d tiny=%s, want %s for ratio %.2f", window, tinyToken, wantTiny, ratio)
								}
								wantMix := "MIXED"
								if mix == mqttMixConnectHeavy {
									wantMix = "CONNECT-HEAVY"
								}
								if mixToken != wantMix {
									t.Fatalf("window %d mix=%s, want %s", window, mixToken, wantMix)
								}
							}
							if infeasiblePayloadPair {
								t.Log("INFEASIBLE payload guarantee: large+0.60 is exercised for tiny/mix semantics only")
							}
						})
					}
				}
			}
		}
	}
}

func TestMQTTClientRatesPreservePlanAggregates(t *testing.T) {
	for _, aggregate := range []int{35, 90, 250, 2000} {
		for _, clients := range []int{1, 5, 20} {
			rates := mqttClientRates(aggregate, clients)
			sum, minRate, maxRate := 0, rates[0], rates[0]
			for _, rate := range rates {
				sum += rate
				if rate < minRate {
					minRate = rate
				}
				if rate > maxRate {
					maxRate = rate
				}
			}
			if sum != aggregate {
				t.Fatalf("aggregate=%d clients=%d allocated sum=%d: %v", aggregate, clients, sum, rates)
			}
			if maxRate-minRate > 1 {
				t.Fatalf("aggregate=%d clients=%d unbalanced allocation: %v", aggregate, clients, rates)
			}
		}
	}
	if got := mqttClientRates(3, 5); !reflect.DeepEqual(got, []int{1, 1, 1, 0, 0}) {
		t.Fatalf("sparse allocation = %v", got)
	}
}

func TestMQTTFloodLegacyEnvelopeDefaults(t *testing.T) {
	dos := NewMQTTFlood(&config.Config{
		MQTTAttackType: "dos", MQTTTinyRatio: -1,
	}, false)
	rng := rand.New(rand.NewSource(17))
	counter := 0
	for i := 0; i < 100; i++ {
		env := dos.buildEnvelope(rng, 0, &counter)
		if env.Label != "MQTT DoS" || env.MQTTMsgType != "CONNECT" ||
			env.FrameLen < 39 || env.FrameLen > 41 {
			t.Fatalf("legacy DoS envelope changed: %+v", env)
		}
	}

	malformed := NewMQTTFlood(&config.Config{
		MQTTAttackType: "malformed", MQTTTinyRatio: -1,
	}, false)
	rng = rand.New(rand.NewSource(19))
	counter = 0
	tiny := 0
	for i := 0; i < 1000; i++ {
		env := malformed.buildEnvelope(rng, 0, &counter)
		if env.Label != "MQTT Malformed Data" || env.MQTTMsgType != "CONNECT" {
			t.Fatalf("legacy malformed identity changed: %+v", env)
		}
		if env.FrameLen < 10 {
			tiny++
		} else if env.FrameLen < 39 || env.FrameLen > 41 {
			t.Fatalf("legacy malformed normal length = %d", env.FrameLen)
		}
	}
	if tiny < 540 || tiny > 660 {
		t.Fatalf("legacy malformed tiny ratio = %.3f, want approximately 0.6", float64(tiny)/1000)
	}
}

func TestMQTTFloodExplicitProfileUsesCampaignGenerator(t *testing.T) {
	build := func() ([]int, []string) {
		flood := NewMQTTFlood(&config.Config{
			Seed: 4242, MQTTAttackType: "dos", MQTTPayloadProfile: mqttPayloadNormal,
			MQTTTinyRatio: 0.60, MQTTMessageMix: mqttMixConnectHeavy,
		}, false)
		rng := rand.New(rand.NewSource(23))
		counter := 0
		lengths := make([]int, 100)
		messages := make([]string, 100)
		for i := range lengths {
			env := flood.buildEnvelope(rng, 0, &counter)
			lengths[i], messages[i] = env.TCPLen, env.MQTTMsgType
			if env.TCPLen != env.FrameLen {
				t.Fatalf("tcp_len=%d frame_len=%d", env.TCPLen, env.FrameLen)
			}
		}
		return lengths, messages
	}
	lengths, messages := build()
	if again, againMessages := build(); !reflect.DeepEqual(lengths, again) || !reflect.DeepEqual(messages, againMessages) {
		t.Fatal("explicit profile is not deterministic for the same seed")
	}
	payload, tiny, mix := formatterEquivalentMQTTTokens(lengths, messages)
	if payload != "NORMAL" || tiny != "HIGH" || mix != "CONNECT-HEAVY" {
		t.Fatalf("explicit flood tokens = payload=%s tiny=%s mix=%s", payload, tiny, mix)
	}
}

func TestMQTTZeroJitterPreservesFixedCadence(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	base := 5 * time.Millisecond
	for i := 0; i < 10; i++ {
		if got := mqttInterval(rng, base, 0); got != base {
			t.Fatalf("zero-jitter interval = %s, want %s", got, base)
		}
	}
	a := rand.New(rand.NewSource(11))
	b := rand.New(rand.NewSource(11))
	for i := 0; i < 20; i++ {
		if x, y := mqttInterval(a, base, 0.5), mqttInterval(b, base, 0.5); x != y {
			t.Fatalf("deterministic jitter diverged: %s != %s", x, y)
		}
	}
}

func TestMQTTAbsolutePacerCatchesUpAfterLateWakeup(t *testing.T) {
	start := time.Unix(0, 0)
	pacer := newMQTTAbsolutePacer(start)
	interval := 500 * time.Microsecond
	if got := pacer.advance(start, interval); got != interval {
		t.Fatalf("first wait = %s, want %s", got, interval)
	}
	// Simulate a host whose timer wakes at 1.1 ms. The second 0.5 ms
	// deadline is already late and must not incur another relative sleep.
	late := start.Add(1100 * time.Microsecond)
	if got := pacer.advance(late, interval); got != -100*time.Microsecond {
		t.Fatalf("late wait = %s, want -100us", got)
	}
	// After that immediate catch-up emission, the next cumulative deadline
	// remains 1.5 ms rather than drifting to 1.6 ms.
	if got := pacer.advance(late, interval); got != 400*time.Microsecond {
		t.Fatalf("recovered wait = %s, want 400us", got)
	}
}

func TestMQTTAbsolutePacerSustainsSubMillisecondCadence(t *testing.T) {
	if testing.Short() {
		t.Skip("real-time scheduler check")
	}
	const targetRate = 2000
	const runFor = 250 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), runFor)
	defer cancel()
	pacer := newMQTTAbsolutePacer(time.Now())
	count := 0
	for pacer.wait(ctx, time.Second/targetRate) {
		count++
	}
	// A relative 500 us timer produced only about 47% of target in the live
	// sentinel. This deliberately broad floor detects that regression while
	// tolerating a busy test host.
	want := int(float64(targetRate) * runFor.Seconds())
	if count < want*8/10 {
		t.Fatalf("absolute pacer emitted %d ticks, want at least %d", count, want*8/10)
	}
	if count > want+2 {
		t.Fatalf("absolute pacer emitted %d ticks, want no more than %d", count, want+2)
	}
}

func TestCoAPPayloadProfilesAreDeterministic(t *testing.T) {
	makePayloads := func(profile string) [][]byte {
		rng := rand.New(rand.NewSource(rngutil.DeriveSeed(42, 1001)))
		out := make([][]byte, 10)
		for i := range out {
			out[i] = ampPayload(rng, profile)
		}
		return out
	}
	for _, profile := range []string{"mixed", "small", "large"} {
		if a, b := makePayloads(profile), makePayloads(profile); !reflect.DeepEqual(a, b) {
			t.Fatalf("%s CoAP payload stream is not deterministic", profile)
		}
	}
	for _, payload := range makePayloads("large") {
		if len(payload) < 600 || len(payload) > 1199 {
			t.Fatalf("large CoAP payload length = %d", len(payload))
		}
	}
}
