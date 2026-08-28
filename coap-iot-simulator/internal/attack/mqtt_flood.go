// Package attack — MQTT flood simulator.
//
// Connects to an MQTT broker and publishes JSON packet envelopes to the
// dashboard's ingest topic, simulating MQTT attack traffic. Each envelope
// mirrors the PacketEnvelope struct so the dashboard ingests and classifies
// the simulated traffic end-to-end.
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

// mqttEnvelope matches the dashboard's ingest.PacketEnvelope JSON schema.
type mqttEnvelope struct {
	TimestampNS    int64  `json:"timestamp_ns"`
	TimestampHuman string `json:"timestamp_human"`
	FrameLen       int    `json:"frame_len"`
	Protocols      string `json:"protocols"`
	EthSrc         string `json:"eth_src"`
	EthDst         string `json:"eth_dst"`
	IPSrc          string `json:"ip_src"`
	IPDst          string `json:"ip_dst"`
	IPFlags        string `json:"ip_flags"`
	IPTTL          int    `json:"ip_ttl"`
	IPProto        int    `json:"ip_proto"`
	IPChecksum     string `json:"ip_checksum"`
	UDPSrcPort     int    `json:"udp_src_port"`
	UDPDstPort     int    `json:"udp_dst_port"`
	CoAPType       int    `json:"coap_type"`
	CoAPTypeName   string `json:"coap_type_name"`
	CoAPCode       string `json:"coap_code"`
	CoAPMessageID  int    `json:"coap_message_id"`
	CoAPToken      string `json:"coap_token"`
	CoAPURIPath    string `json:"coap_uri_path"`
	CoAPPayload    string `json:"coap_payload"`
	CoAPPayloadLen int    `json:"coap_payload_len"`
	CoAPRawLen     int    `json:"coap_raw_len"`
	Label          string `json:"label"`
	DeviceID       string `json:"device_id"`
	IsDropped      bool   `json:"is_dropped"`
	TCPSrcPort     int    `json:"tcp_src_port"`
	TCPDstPort     int    `json:"tcp_dst_port"`
	TCPFlags       string `json:"tcp_flags"`
	TCPLen         int    `json:"tcp_len"` // TCP segment length (= the MQTT message size); the model's size feature
	MQTTMsgType    string `json:"mqtt_msg_type"`
	MQTTQoS        int    `json:"mqtt_qos"`
	MQTTKalive     int    `json:"mqtt_kalive"`
	MQTTMsgID      int    `json:"mqtt_msg_id"`
}

const mqttTopic = "iot/coap/traffic/mqtt"

// MQTTFlood publishes simulated MQTT attack envelopes to the broker.
type MQTTFlood struct {
	cfg          *config.Config
	verbose      bool
	sent         atomic.Int64
	campaignTiny *mqttTinyQuota
}

// NewMQTTFlood creates a new MQTT flood simulator.
func NewMQTTFlood(cfg *config.Config, verbose bool) *MQTTFlood {
	m := &MQTTFlood{cfg: cfg, verbose: verbose}
	if cfg.MQTTPayloadProfile != "" {
		m.campaignTiny = newMQTTTinyQuota(
			effectiveMQTTTinyRatio(cfg, mqttLabel(cfg.MQTTAttackType)), cfg.Seed,
		)
	}
	return m
}

// Run connects to the broker and runs the selected attack scenario for the
// configured duration, then returns.
func (m *MQTTFlood) Run(ctx context.Context) error {
	attackCtx, cancel := context.WithTimeout(ctx, m.cfg.MQTTDuration)
	defer cancel()

	opts := pahomqtt.NewClientOptions().
		AddBroker(m.cfg.MQTTBroker).
		SetClientID(fmt.Sprintf("mqtt-flood-%d", time.Now().UnixNano()%10000)).
		SetAutoReconnect(true).
		SetCleanSession(true)

	client := pahomqtt.NewClient(opts)
	if token := client.Connect(); token.Wait() && token.Error() != nil {
		return fmt.Errorf("mqtt connect: %w", token.Error())
	}
	defer client.Disconnect(500)

	// The malformed scenario must stay in the NORMAL rate band (<53 pkt/s) so a window reads
	// rate=NORMAL + tiny=HIGH — the trained MQTTEEB-D Malformed signature (median ~33 pkt/s).
	// DoS keeps the high MQTTRate (its signal IS the elevated rate).
	aggregateRate := m.cfg.MQTTRate
	if m.cfg.MQTTAttackType == "malformed" {
		aggregateRate = m.cfg.MQTTMalformedRate
	}

	log.Printf("[MQTTFlood] Connected to %s | attack=%s | clients=%d | rate=%d pkt/s | duration=%s",
		m.cfg.MQTTBroker, m.cfg.MQTTAttackType, m.cfg.MQTTClients, aggregateRate, m.cfg.MQTTDuration)
	log.Printf("[MQTTFlood] profile mix=%s payload=%s tiny=%.3f jitter=%.3f seed=%d",
		effectiveMQTTMix(m.cfg, mqttMixConnectHeavy),
		effectiveMQTTPayload(m.cfg, mqttPayloadSmall),
		effectiveMQTTTinyRatio(m.cfg, mqttLabel(m.cfg.MQTTAttackType)),
		effectiveMQTTJitter(m.cfg, 0), m.cfg.Seed)

	var wg sync.WaitGroup
	for i, rate := range mqttClientRates(aggregateRate, m.cfg.MQTTClients) {
		if rate == 0 {
			continue
		}
		wg.Add(1)
		go func(clientID, clientRate int) {
			defer wg.Done()
			m.runClient(attackCtx, client, clientID, clientRate)
		}(i, rate)
	}

	wg.Wait()
	log.Printf("[MQTTFlood] Done. Total envelopes published: %d", m.sent.Load())
	return nil
}

// Sent returns the total number of envelopes published.
func (m *MQTTFlood) Sent() int64 {
	return m.sent.Load()
}

func (m *MQTTFlood) runClient(ctx context.Context, client pahomqtt.Client, clientID, rate int) {
	interval := time.Second / time.Duration(rate)
	rng := rand.New(rand.NewSource(rngutil.DeriveSeed(m.cfg.Seed, uint64(100+clientID))))
	msgCounter := 0
	pacer := newMQTTAbsolutePacer(time.Now())

	for {
		if !pacer.wait(ctx, mqttInterval(rng, interval, effectiveMQTTJitter(m.cfg, 0))) {
			return
		}
		env := m.buildEnvelope(rng, clientID, &msgCounter)
		payload, _ := json.Marshal(env)
		client.Publish(mqttTopic, 0, false, payload)
		m.sent.Add(1)

		if m.verbose && m.sent.Load()%500 == 0 {
			log.Printf("[MQTTFlood] Published %d envelopes", m.sent.Load())
		}
	}
}

func (m *MQTTFlood) buildEnvelope(rng *rand.Rand, clientID int, msgCounter *int) mqttEnvelope {
	now := time.Now()
	*msgCounter++

	base := mqttEnvelope{
		TimestampNS:    now.UnixNano(),
		TimestampHuman: now.Format("Jan 02, 2006 15:04:05.000000000 MST"),
		Protocols:      "eth:ethertype:ip:tcp:mqtt",
		EthSrc:         "aa:bb:cc:dd:ee:ff",
		EthDst:         "ff:ee:dd:cc:bb:aa",
		IPSrc:          fmt.Sprintf("10.0.%d.%d", clientID/254+1, clientID%254+1),
		IPDst:          "10.0.0.1",
		IPFlags:        "0x02",
		IPTTL:          64,
		IPProto:        6, // TCP
		IPChecksum:     "0x0000",
		TCPSrcPort:     40000 + rng.Intn(20000),
		TCPDstPort:     1883,
		DeviceID:       fmt.Sprintf("mqtt-flood-%d", clientID),
	}

	base.Label = mqttLabel(m.cfg.MQTTAttackType)
	base.MQTTMsgType = mqttMessageType(rng, effectiveMQTTMix(m.cfg, mqttMixConnectHeavy))
	base.MQTTKalive = 60
	base.MQTTQoS = 0
	if base.MQTTMsgType == "PUBLISH" {
		base.MQTTQoS = []int{0, 0, 1, 2}[rng.Intn(4)]
		base.MQTTMsgID = *msgCounter
		base.CoAPURIPath = benignTopics[rng.Intn(len(benignTopics))]
	} else if base.MQTTMsgType == "SUBSCRIBE" {
		base.MQTTMsgID = *msgCounter
	}
	base.TCPFlags = "0x0018" // PSH+ACK
	if m.campaignTiny != nil {
		base.FrameLen = mqttCampaignFrameLen(
			rng, base.MQTTMsgType, m.cfg.MQTTPayloadProfile, m.campaignTiny,
		)
	} else {
		base.FrameLen = mqttFrameLen(
			rng,
			base.MQTTMsgType,
			effectiveMQTTPayload(m.cfg, mqttPayloadSmall),
			effectiveMQTTTinyRatio(m.cfg, base.Label),
		)
	}

	base.TCPLen = base.FrameLen // the simulator's FrameLen is the message size = the TCP segment length
	return base
}

func mqttLabel(attackType string) string {
	if attackType == "malformed" {
		return "MQTT Malformed Data"
	}
	return "MQTT DoS"
}
