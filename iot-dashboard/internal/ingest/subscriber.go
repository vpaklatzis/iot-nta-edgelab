package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	pahomqtt "github.com/eclipse/paho.mqtt.golang"

	"iot-dashboard/internal/config"
)

const (
	defaultBatchSize     = 500
	defaultBatchInterval = 100 * time.Millisecond
	shutdownFlushTimeout = 5 * time.Second
)

// Flusher is implemented by the DB layer; called when a batch is ready.
type Flusher interface {
	BatchInsert(ctx context.Context, packets []PacketEnvelope) (int64, error)
}

// Subscriber connects to the MQTT broker, consumes CoAP packet envelopes,
// and writes them to the database in batches for maximum throughput.
type Subscriber struct {
	client       pahomqtt.Client
	flusher      Flusher
	topic        string
	droppedTopic string
	verbose      bool

	mu          sync.Mutex
	flushMu     sync.Mutex
	buffer      []PacketEnvelope
	batchSize   int
	interval    time.Duration
	flushSignal chan struct{}

	// totalInserted is incremented after each successful flush.
	totalInserted int64
}

// NewSubscriber connects to the MQTT broker and returns a ready Subscriber.
func NewSubscriber(cfg *config.Config, flusher Flusher) (*Subscriber, error) {
	interval := defaultBatchInterval
	if cfg.BatchInterval != "" {
		d, err := time.ParseDuration(cfg.BatchInterval)
		if err != nil {
			return nil, fmt.Errorf("ingest: bad batch interval %q: %w", cfg.BatchInterval, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("ingest: batch interval must be greater than zero")
		}
		interval = d
	}
	batchSize := defaultBatchSize
	if cfg.BatchSize > 0 {
		batchSize = cfg.BatchSize
	}

	s := &Subscriber{
		flusher:      flusher,
		topic:        cfg.MQTTTopicFilter,
		droppedTopic: cfg.MQTTDroppedTopic,
		verbose:      cfg.Verbose,
		batchSize:    batchSize,
		interval:     interval,
		flushSignal:  make(chan struct{}, 1),
	}

	opts := pahomqtt.NewClientOptions().
		AddBroker(cfg.MQTTBroker).
		SetClientID(cfg.MQTTClientID).
		SetAutoReconnect(true).
		SetConnectRetry(true).
		SetConnectRetryInterval(2 * time.Second).
		SetOnConnectHandler(func(c pahomqtt.Client) {
			log.Printf("[Ingest] Connected to MQTT broker %s", cfg.MQTTBroker)
			// Re-subscribe on reconnect.
			c.Subscribe(s.topic, 1, s.handleMessage)
			if s.droppedTopic != "" {
				c.Subscribe(s.droppedTopic, 1, s.handleDroppedMessage)
			}
		}).
		SetConnectionLostHandler(func(_ pahomqtt.Client, err error) {
			log.Printf("[Ingest] MQTT connection lost: %v", err)
		})

	if cfg.MQTTUsername != "" {
		opts.SetUsername(cfg.MQTTUsername)
		opts.SetPassword(cfg.MQTTPassword)
	}

	s.client = pahomqtt.NewClient(opts)
	tok := s.client.Connect()
	if !tok.WaitTimeout(10 * time.Second) {
		return nil, fmt.Errorf("ingest: MQTT connection timeout")
	}
	if tok.Error() != nil {
		return nil, fmt.Errorf("ingest: MQTT connect: %w", tok.Error())
	}

	return s, nil
}

// Run starts the ticker-based flush loop and blocks until ctx is cancelled.
func (s *Subscriber) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	if s.droppedTopic != "" {
		log.Printf("[Ingest] Subscribed to %s + %s | batch=%d | interval=%s",
			s.topic, s.droppedTopic, s.batchSize, s.interval)
	} else {
		log.Printf("[Ingest] Subscribed to %s | batch=%d | interval=%s",
			s.topic, s.batchSize, s.interval)
	}

	for {
		select {
		case <-ctx.Done():
			// Stop MQTT delivery before draining the final buffer, then use a
			// fresh bounded context because ctx is already cancelled here.
			if s.client != nil {
				s.client.Disconnect(500)
			}
			flushCtx, cancel := context.WithTimeout(context.Background(), shutdownFlushTimeout)
			s.flush(flushCtx)
			cancel()
			log.Printf("[Ingest] Stopped. Total inserted: %d", s.TotalInserted())
			return
		case <-s.flushSignal:
			s.flush(ctx)
		case <-ticker.C:
			s.flush(ctx)
		}
	}
}

// TotalInserted returns the cumulative number of rows written to the database.
func (s *Subscriber) TotalInserted() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalInserted
}

// handleMessage is invoked by the Paho MQTT client for every received traffic message.
func (s *Subscriber) handleMessage(_ pahomqtt.Client, msg pahomqtt.Message) {
	var env PacketEnvelope
	if err := json.Unmarshal(msg.Payload(), &env); err != nil {
		if s.verbose {
			log.Printf("[Ingest] JSON parse error: %v", err)
		}
		return
	}
	s.ingestEnvelope(env)
}

// handleDroppedMessage is invoked for messages on the dropped-packet topic.
func (s *Subscriber) handleDroppedMessage(_ pahomqtt.Client, msg pahomqtt.Message) {
	var env PacketEnvelope
	if err := json.Unmarshal(msg.Payload(), &env); err != nil {
		if s.verbose {
			log.Printf("[Ingest] JSON parse error (dropped): %v", err)
		}
		return
	}
	env.IsDropped = true
	s.ingestEnvelope(env)
}

// ingestEnvelope appends a packet to the buffer and triggers a flush if needed.
func (s *Subscriber) ingestEnvelope(env PacketEnvelope) {
	s.mu.Lock()
	s.buffer = append(s.buffer, env)
	shouldFlush := len(s.buffer) >= s.batchSize
	s.mu.Unlock()

	if shouldFlush {
		// Coalesce threshold notifications. Run owns the flush loop, so MQTT
		// callbacks never create an unbounded set of background goroutines.
		select {
		case s.flushSignal <- struct{}{}:
		default:
		}
	}
}

// flush drains the buffer and calls BatchInsert.
func (s *Subscriber) flush(ctx context.Context) {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	if len(s.buffer) == 0 {
		s.mu.Unlock()
		return
	}
	batch := s.buffer
	s.buffer = make([]PacketEnvelope, 0, s.batchSize)
	s.mu.Unlock()

	n, err := s.flusher.BatchInsert(ctx, batch)
	if err != nil {
		// Preserve the failed batch ahead of packets that arrived while the DB
		// call was in flight. The next interval or threshold signal retries it.
		s.mu.Lock()
		requeued := make([]PacketEnvelope, 0, len(batch)+len(s.buffer))
		requeued = append(requeued, batch...)
		requeued = append(requeued, s.buffer...)
		s.buffer = requeued
		s.mu.Unlock()
		log.Printf("[Ingest] BatchInsert error: %v", err)
		return
	}

	s.mu.Lock()
	s.totalInserted += n
	s.mu.Unlock()

	if s.verbose {
		log.Printf("[Ingest] Flushed %d rows", n)
	}
}
