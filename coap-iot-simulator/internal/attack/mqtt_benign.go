// Package attack — benign MQTT generator (live honesty).
//
// Publishes realistic pub/sub envelopes to the dashboard's ingest topic so the
// live system sees normal MQTT traffic, not only attacks. Each client follows a
// real connection lifecycle: CONNECT once, SUBSCRIBE, then periodic PUBLISH across varied
// topics/QoS with periodic PINGREQ keepalives. For the combined8 detector benign MQTT must read
// rate=NORMAL + payload=NORMAL + tiny=LOW: the run rate is kept in the NORMAL band (see -mqtt-rate
// for this service, ~35/s, matching MQTTEEB-D benign ~37/s). Keepalive PINGREQs (genuinely ~2B) no
// longer inflate tiny — the detector's tiny feature now EXCLUDES keepalive (fix B in formatter.go +
// prepare_mqtt_multiclass) — so the keepalive rate is free and benign stays Benign regardless.
package attack

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	pahomqtt "github.com/eclipse/paho.mqtt.golang"

	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/rngutil"
)

var benignTopics = []string{
	"home/livingroom/temp", "home/kitchen/humidity", "factory/line1/pressure",
	"fleet/veh7/gps", "hvac/zone3/setpoint", "meter/elec/usage",
}

// MQTTBenign publishes realistic benign MQTT pub/sub envelopes to the broker.
type MQTTBenign struct {
	cfg          *config.Config
	verbose      bool
	sent         atomic.Int64
	campaignTiny *mqttTinyQuota
}

// NewMQTTBenign creates a benign MQTT generator.
func NewMQTTBenign(cfg *config.Config, verbose bool) *MQTTBenign {
	m := &MQTTBenign{cfg: cfg, verbose: verbose}
	if cfg.MQTTPayloadProfile != "" {
		m.campaignTiny = newMQTTTinyQuota(
			effectiveMQTTTinyRatio(cfg, "Benign"), cfg.Seed,
		)
	}
	return m
}

// Run connects to the broker and publishes benign pub/sub for MQTTDuration
// (or until ctx is cancelled).
func (m *MQTTBenign) Run(ctx context.Context) error {
	runCtx := ctx
	if m.cfg.MQTTDuration > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, m.cfg.MQTTDuration)
		defer cancel()
	}

	opts := pahomqtt.NewClientOptions().
		AddBroker(m.cfg.MQTTBroker).
		SetClientID(fmt.Sprintf("mqtt-benign-%d", time.Now().UnixNano()%10000)).
		SetAutoReconnect(true).SetCleanSession(true)
	client := pahomqtt.NewClient(opts)
	if token := client.Connect(); token.Wait() && token.Error() != nil {
		return fmt.Errorf("mqtt connect: %w", token.Error())
	}
	defer client.Disconnect(500)

	log.Printf("[MQTTBenign] Connected to %s | clients=%d | rate=%d pkt/s | duration=%s",
		m.cfg.MQTTBroker, m.cfg.MQTTClients, m.cfg.MQTTRate, m.cfg.MQTTDuration)
	log.Printf("[MQTTBenign] profile mix=%s payload=%s tiny=%.3f jitter=%.3f seed=%d",
		effectiveMQTTMix(m.cfg, mqttMixTelemetryMixed),
		effectiveMQTTPayload(m.cfg, mqttPayloadNormal),
		effectiveMQTTTinyRatio(m.cfg, "Benign"), effectiveMQTTJitter(m.cfg, 0.3), m.cfg.Seed)

	var wg sync.WaitGroup
	for i, rate := range mqttClientRates(m.cfg.MQTTRate, m.cfg.MQTTClients) {
		if rate == 0 {
			continue
		}
		wg.Add(1)
		go func(clientID, clientRate int) {
			defer wg.Done()
			m.runClient(runCtx, client, clientID, clientRate)
		}(i, rate)
	}
	wg.Wait()
	log.Printf("[MQTTBenign] Done. Total envelopes published: %d", m.sent.Load())
	return nil
}

// Sent returns the total number of envelopes published.
func (m *MQTTBenign) Sent() int64 { return m.sent.Load() }

func (m *MQTTBenign) runClient(ctx context.Context, client pahomqtt.Client, clientID, rate int) {
	rng := rand.New(rand.NewSource(rngutil.DeriveSeed(m.cfg.Seed, uint64(200+clientID))))
	mix := effectiveMQTTMix(m.cfg, mqttMixTelemetryMixed)
	payloadProfile := effectiveMQTTPayload(m.cfg, mqttPayloadNormal)
	tinyRatio := effectiveMQTTTinyRatio(m.cfg, "Benign")
	base := func() mqttEnvelope {
		now := time.Now()
		return mqttEnvelope{
			TimestampNS:    now.UnixNano(),
			TimestampHuman: now.Format("Jan 02, 2006 15:04:05.000000000 MST"),
			Protocols:      "eth:ethertype:ip:tcp:mqtt",
			EthSrc:         "aa:bb:cc:dd:ee:ff", EthDst: "ff:ee:dd:cc:bb:aa",
			IPSrc:   fmt.Sprintf("10.1.%d.%d", clientID/254+1, clientID%254+1),
			IPDst:   "10.0.0.1",
			IPFlags: "0x02", IPTTL: 64, IPProto: 6, IPChecksum: "0x0000",
			TCPSrcPort: 40000 + rng.Intn(20000), TCPDstPort: 1883,
			TCPFlags: "0x0018", // PSH+ACK (established session; low FIN churn)
			Label:    "Benign", DeviceID: fmt.Sprintf("mqtt-dev-%d", clientID),
			MQTTKalive: 60,
		}
	}
	publish := func(e mqttEnvelope) {
		e.TCPLen = e.FrameLen // FrameLen is the message size = the TCP segment length the model trained on
		payload, _ := json.Marshal(e)
		client.Publish(mqttTopic, 0, false, payload)
		m.sent.Add(1)
	}
	frameLen := func(msgType string) int {
		if m.campaignTiny != nil {
			return mqttCampaignFrameLen(rng, msgType, m.cfg.MQTTPayloadProfile, m.campaignTiny)
		}
		return mqttFrameLen(rng, msgType, payloadProfile, tinyRatio)
	}

	// Session open: one CONNECT then one SUBSCRIBE (the benign signature DoS lacks).
	c := base()
	c.MQTTMsgType = "CONNECT"
	c.FrameLen = frameLen(c.MQTTMsgType)
	publish(c)
	s := base()
	s.MQTTMsgType = "SUBSCRIBE"
	s.MQTTMsgID = 1
	s.FrameLen = frameLen(s.MQTTMsgType)
	publish(s)

	interval := time.Second / time.Duration(rate)
	pacer := newMQTTAbsolutePacer(time.Now())
	msgID := 1
	for {
		if !pacer.wait(ctx, mqttInterval(rng, interval, effectiveMQTTJitter(m.cfg, 0.3))) {
			return
		}
		e := base()
		e.MQTTMsgType = mqttMessageType(rng, mix)
		switch e.MQTTMsgType {
		case "PUBLISH": // steady telemetry PUBLISH (varied topic/QoS/size)
			msgID++
			e.MQTTQoS = []int{0, 0, 1, 2}[rng.Intn(4)]
			e.MQTTMsgID = msgID
			e.CoAPURIPath = benignTopics[rng.Intn(len(benignTopics))] // (reused field: topic hint)
		case "PINGREQ": // keepalive (~10% in the telemetry-mixed profile)
			// Intentionally keepalive-heavy: pre-fix-B this drove tiny>7% -> tiny=HIGH -> MQTT Malformed
			// Data. With fix B the tiny feature excludes keepalive, so this benign MQTT reads tiny=LOW
			// and classifies Benign — the keepalive rate no longer affects the label.
		case "SUBSCRIBE": // occasional re-subscribe
			e.MQTTMsgID = msgID
		}
		e.FrameLen = frameLen(e.MQTTMsgType)
		publish(e)
		if m.verbose && m.sent.Load()%500 == 0 {
			log.Printf("[MQTTBenign] Published %d envelopes", m.sent.Load())
		}
	}
}
