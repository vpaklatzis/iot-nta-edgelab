// Package control subscribes to the MQTT control topic and applies
// mitigation rules to the gateway's FilterManager.
package control

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"strings"
	"time"

	pahomqtt "github.com/eclipse/paho.mqtt.golang"

	"coap-mqtt-gateway/internal/filter"
	"coap-mqtt-gateway/internal/mqtt"
)

const (
	topicMitigate       = "iot/coap/control/mitigate"
	topicAck            = "iot/coap/control/ack"
	minConfidenceThresh = 0.60 // commands below this are rejected
)

// MitigateCommand mirrors the JSON published by the dashboard.
type MitigateCommand struct {
	Action     string  `json:"action"`
	SourceIP   string  `json:"source_ip"`
	Resource   string  `json:"resource"`
	MaxRPS     int     `json:"max_rps"`
	TTLSeconds int     `json:"ttl_seconds"`
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence"`
	Timestamp  string  `json:"timestamp"`
}

// AckMessage is sent back to the dashboard after a rule is applied.
type AckMessage struct {
	Action    string `json:"action"`
	SourceIP  string `json:"source_ip"`
	Resource  string `json:"resource"`
	AppliedAt string `json:"applied_at"`
	ExpiresAt string `json:"expires_at"`
}

// Subscriber listens for mitigation commands and applies them to the FilterManager.
type Subscriber struct {
	client pahomqtt.Client
	fm     *filter.FilterManager
	pub    *mqtt.Publisher
}

// New connects to the MQTT broker and returns a Subscriber ready to receive commands.
func New(brokerURL, clientID, username, password string, fm *filter.FilterManager, pub *mqtt.Publisher) (*Subscriber, error) {
	s := &Subscriber{fm: fm, pub: pub}

	opts := pahomqtt.NewClientOptions().
		AddBroker(brokerURL).
		SetClientID(clientID).
		SetAutoReconnect(true).
		SetConnectRetry(true).
		SetConnectRetryInterval(2 * time.Second).
		SetOnConnectHandler(func(c pahomqtt.Client) {
			log.Printf("[Control] MQTT connected; subscribing to %s", topicMitigate)
			c.Subscribe(topicMitigate, 1, s.handleCommand)
		}).
		SetConnectionLostHandler(func(_ pahomqtt.Client, err error) {
			log.Printf("[Control] MQTT connection lost: %v", err)
		})
	if username != "" {
		opts.SetUsername(username)
		opts.SetPassword(password)
	}

	s.client = pahomqtt.NewClient(opts)
	tok := s.client.Connect()
	if !tok.WaitTimeout(10 * time.Second) {
		return nil, fmt.Errorf("control: MQTT connection timeout to %s", brokerURL)
	}
	if tok.Error() != nil {
		return nil, fmt.Errorf("control: MQTT connect: %w", tok.Error())
	}

	return s, nil
}

// Close disconnects from the MQTT broker.
func (s *Subscriber) Close() {
	s.client.Disconnect(250)
}

// handleCommand processes a single mitigation command from the dashboard.
func (s *Subscriber) handleCommand(_ pahomqtt.Client, msg pahomqtt.Message) {
	var cmd MitigateCommand
	if err := json.Unmarshal(msg.Payload(), &cmd); err != nil {
		log.Printf("[Control] Parse error: %v", err)
		return
	}

	ack, err := s.applyCommand(cmd, time.Now())
	if err != nil {
		log.Printf("[Control] Rejected command: %v", err)
		return
	}

	payload, err := json.Marshal(ack)
	if err != nil {
		log.Printf("[Control] ACK marshal error: %v", err)
		return
	}
	if err := s.pub.PublishRaw(topicAck, payload); err != nil {
		log.Printf("[Control] ACK publish error: %v", err)
	}
}

// applyCommand validates and applies one mitigation command. Passing the
// application time in makes rule TTLs and acknowledgments deterministic in
// tests and keeps their timestamps internally consistent.
func (s *Subscriber) applyCommand(cmd MitigateCommand, now time.Time) (AckMessage, error) {
	cmd.Action = strings.TrimSpace(cmd.Action)
	cmd.SourceIP = strings.TrimSpace(cmd.SourceIP)
	cmd.Resource = strings.TrimSpace(cmd.Resource)

	action, err := validateCommand(cmd)
	if err != nil {
		return AckMessage{}, err
	}

	ack := AckMessage{
		Action:    cmd.Action,
		SourceIP:  cmd.SourceIP,
		Resource:  cmd.Resource,
		AppliedAt: now.UTC().Format(time.RFC3339),
	}

	// Handle clear separately — it removes the selected rule and still emits
	// an acknowledgment so the dashboard can close the control-loop request.
	if action == filter.ActionClear {
		s.fm.Apply(filter.FilterRule{
			Action:   filter.ActionClear,
			SourceIP: cmd.SourceIP,
			Resource: cmd.Resource,
		})
		log.Printf("[Control] Cleared rule: source_ip=%s resource=%s", cmd.SourceIP, cmd.Resource)
		return ack, nil
	}

	ttl := time.Duration(cmd.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	rule := filter.FilterRule{
		Action:     action,
		SourceIP:   cmd.SourceIP,
		Resource:   cmd.Resource,
		MaxRPS:     cmd.MaxRPS,
		ExpiresAt:  now.Add(ttl),
		Confidence: cmd.Confidence,
		Reason:     cmd.Reason,
	}
	s.fm.Apply(rule)

	log.Printf("[Control] Applied rule: action=%s source_ip=%s resource=%s ttl=%s",
		cmd.Action, cmd.SourceIP, cmd.Resource, ttl)

	ack.ExpiresAt = rule.ExpiresAt.UTC().Format(time.RFC3339)
	return ack, nil
}

func validateCommand(cmd MitigateCommand) (filter.Action, error) {
	if math.IsNaN(cmd.Confidence) || math.IsInf(cmd.Confidence, 0) ||
		cmd.Confidence < minConfidenceThresh || cmd.Confidence > 1 {
		return "", fmt.Errorf("confidence must be between %.2f and 1.00", minConfidenceThresh)
	}

	action := filter.Action(cmd.Action)
	switch action {
	case filter.ActionBlock:
		if cmd.SourceIP == "" {
			return "", fmt.Errorf("block requires source_ip")
		}
	case filter.ActionRateLimit:
		if cmd.SourceIP == "" {
			return "", fmt.Errorf("rate_limit requires source_ip")
		}
		if cmd.MaxRPS <= 0 {
			return "", fmt.Errorf("rate_limit requires max_rps greater than zero")
		}
	case filter.ActionRestrictResource:
		if cmd.Resource == "" {
			return "", fmt.Errorf("restrict_resource requires resource")
		}
	case filter.ActionClear:
		if cmd.SourceIP == "" && cmd.Resource == "" {
			return "", fmt.Errorf("clear requires source_ip or resource")
		}
	default:
		return "", fmt.Errorf("unsupported action %q", cmd.Action)
	}

	return action, nil
}
