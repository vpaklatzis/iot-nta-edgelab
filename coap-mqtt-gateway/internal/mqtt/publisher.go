// Package mqtt wraps the Eclipse Paho MQTT client for publishing
// CoAP packet envelopes to an MQTT broker.
package mqtt

import (
	"fmt"
	"log"
	"time"

	pahomqtt "github.com/eclipse/paho.mqtt.golang"

	"coap-mqtt-gateway/internal/config"
	"coap-mqtt-gateway/internal/envelope"
)

const publishTimeout = 5 * time.Second

// Publisher publishes PacketEnvelopes to an MQTT broker.
type Publisher struct {
	client      pahomqtt.Client
	topicPrefix string
	qos         byte
	verbose     bool
}

// NewPublisher connects to the MQTT broker specified in cfg and returns a
// Publisher ready to send messages.
func NewPublisher(cfg *config.Config) (*Publisher, error) {
	opts := pahomqtt.NewClientOptions().
		AddBroker(cfg.MQTTBroker).
		SetClientID(cfg.MQTTClientID).
		SetAutoReconnect(true).
		SetConnectRetry(true).
		SetConnectRetryInterval(2 * time.Second).
		SetOnConnectHandler(func(_ pahomqtt.Client) {
			log.Printf("[MQTT] Connected to %s", cfg.MQTTBroker)
		}).
		SetConnectionLostHandler(func(_ pahomqtt.Client, err error) {
			log.Printf("[MQTT] Connection lost: %v", err)
		})

	if cfg.MQTTUsername != "" {
		opts.SetUsername(cfg.MQTTUsername)
		opts.SetPassword(cfg.MQTTPassword)
	}

	client := pahomqtt.NewClient(opts)
	tok := client.Connect()
	if !tok.WaitTimeout(10 * time.Second) {
		return nil, fmt.Errorf("mqtt: connection timeout to %s", cfg.MQTTBroker)
	}
	if tok.Error() != nil {
		return nil, fmt.Errorf("mqtt: connect: %w", tok.Error())
	}

	return &Publisher{
		client:      client,
		topicPrefix: cfg.MQTTTopicPrefix,
		qos:         cfg.MQTTQoS,
		verbose:     cfg.Verbose,
	}, nil
}

// Publish serialises env to JSON and publishes it to the appropriate MQTT topic.
func (p *Publisher) Publish(env *envelope.PacketEnvelope) error {
	payload, err := env.ToJSON()
	if err != nil {
		return fmt.Errorf("mqtt: marshal: %w", err)
	}

	topic := env.MQTTTopic(p.topicPrefix)
	tok := p.client.Publish(topic, p.qos, false, payload)
	if !tok.WaitTimeout(publishTimeout) {
		return fmt.Errorf("mqtt: publish timeout on %s", topic)
	}
	if tok.Error() != nil {
		return fmt.Errorf("mqtt: publish: %w", tok.Error())
	}

	if p.verbose {
		log.Printf("[MQTT] Published %d bytes → %s", len(payload), topic)
	}
	return nil
}

// PublishRaw sends an arbitrary payload to the given topic.
// Used for control ACKs and dropped-packet notifications.
func (p *Publisher) PublishRaw(topic string, payload []byte) error {
	tok := p.client.Publish(topic, p.qos, false, payload)
	if !tok.WaitTimeout(publishTimeout) {
		return fmt.Errorf("mqtt: publish timeout on %s", topic)
	}
	if tok.Error() != nil {
		return fmt.Errorf("mqtt: publish: %w", tok.Error())
	}
	return nil
}

// Close disconnects from the MQTT broker gracefully.
func (p *Publisher) Close() {
	p.client.Disconnect(250)
}
