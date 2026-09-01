package classify

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/schema"
	"github.com/jackc/pgx/v5/pgxpool"

	"iot-dashboard/internal/config"
)

const (
	windowNS      = 2_000_000_000 // 2 seconds in nanoseconds
	minPackets    = 3             // skip windows with fewer packets
	maxBackoffSec = 60            // max backoff on consecutive backend failures
)

// Classifier periodically fetches packet windows from TimescaleDB, classifies them through the
// selected inference backend, and stores the results.
type Classifier struct {
	pool *pgxpool.Pool
	// model is retained for the default LLM path and the generate test hook. It is nil for GB.
	model     *openai.ChatModel
	backend   inferenceBackend
	modelName string
	interval  time.Duration
	batchSize int
	verbose   bool

	mu              sync.Mutex
	hwm             int64 // high-water-mark: end of last classified window
	totalClassified int64
	consecutiveFail int
}

// NewClassifier creates a window classifier using either the default Eino/OpenAI LLM backend or
// the configured GB HTTP sidecar. Windowing, prompt routing, storage, and mitigation stay in Go.
func NewClassifier(cfg *config.Config, pool *pgxpool.Pool) (*Classifier, error) {
	interval, err := time.ParseDuration(cfg.ClassifyInterval)
	if err != nil {
		return nil, fmt.Errorf("classify: bad interval %q: %w", cfg.ClassifyInterval, err)
	}
	if interval <= 0 {
		return nil, fmt.Errorf("classify: interval must be greater than zero")
	}

	backend, model, err := newClassifierBackend(context.Background(), cfg)
	if err != nil {
		return nil, err
	}

	return &Classifier{
		pool:      pool,
		model:     model,
		backend:   backend,
		modelName: backend.Name(),
		interval:  interval,
		batchSize: cfg.ClassifyBatchSize,
		verbose:   cfg.Verbose,
	}, nil
}

// Run starts the ticker-based classification loop and blocks until ctx is cancelled.
func (c *Classifier) Run(ctx context.Context) {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	log.Printf("[Classify] Started | interval=%s | batch=%d | model=%s",
		c.interval, c.batchSize, c.modelName)

	for {
		select {
		case <-ctx.Done():
			c.mu.Lock()
			total := c.totalClassified
			c.mu.Unlock()
			log.Printf("[Classify] Stopped. Total windows classified: %d", total)
			return
		case <-ticker.C:
			c.classifyNextBatch(ctx)
		}
	}
}

// TotalClassified returns the cumulative number of windows classified.
func (c *Classifier) TotalClassified() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.totalClassified
}

// classifyNextBatch fetches the next batch of 2-second windows and classifies each.
func (c *Classifier) classifyNextBatch(ctx context.Context) {
	hwm, err := c.getHWM(ctx)
	if err != nil {
		log.Printf("[Classify] HWM error: %v", err)
		return
	}

	// Only classify windows that have fully elapsed.
	nowNS := time.Now().UnixNano()
	maxEndNS := nowNS - windowNS // window must be fully in the past

	classified := 0
	for i := 0; i < c.batchSize; i++ {
		windowStart := hwm + int64(i)*int64(windowNS)
		windowEnd := windowStart + int64(windowNS)

		if windowEnd > maxEndNS {
			break // window not yet complete
		}

		ok := c.classifyWindow(ctx, windowStart, windowEnd)
		if !ok {
			break // backend error — stop batch, retry next tick
		}
		classified++
	}

	if classified > 0 {
		c.mu.Lock()
		c.totalClassified += int64(classified)
		c.consecutiveFail = 0
		c.mu.Unlock()
		if c.verbose {
			log.Printf("[Classify] Classified %d windows", classified)
		}
	}
}

// classifyWindow processes a single 2-second window.
// promptProtoFor picks the per-protocol prompt for a window by its dominant protocol: MQTT when MQTT
// packets are a majority, else TCP when non-MQTT TCP packets (port scan / Telnet brute force) are a
// majority, else CoAP (the default, whose Other class also covers anything else). Precedence is
// MQTT > TCP > CoAP so an MQTT-over-TCP window routes to the MQTT prompt, not the plain-TCP one.
func promptProtoFor(packets []flowPacket) PromptProto {
	mqttCount, tcpCount := 0, 0
	for _, p := range packets {
		switch {
		case p.MQTTMsgType != "":
			mqttCount++
		case isPlainTCP(simplifyProtocol(p.Protocols)):
			tcpCount++
		}
	}
	switch {
	case mqttCount*2 > len(packets):
		return PromptMQTT
	case tcpCount*2 > len(packets):
		return PromptTCP
	default:
		return PromptCoAP
	}
}

func (c *Classifier) classifyWindow(ctx context.Context, startNS, endNS int64) bool {
	// Fetch packets for this window.
	packets, err := c.fetchPackets(ctx, startNS, endNS)
	if err != nil {
		log.Printf("[Classify] Fetch error [%d-%d]: %v", startNS, endNS, err)
		return false
	}

	if len(packets) < minPackets {
		// Not enough packets — record as empty window and advance.
		c.advanceHWM(endNS)
		return true
	}

	// Format into the training data flow-window text.
	flowText := FormatFlowWindow(packets, startNS)

	// Route to the protocol-specific prompt by the window's dominant protocol.
	proto := promptProtoFor(packets)

	// Build the exact routed prompt once. The GB backend receives messages[0].Content verbatim;
	// the default LLM backend receives the unchanged Eino message slice.
	messages := BuildPrompt(flowText, proto)
	// For GB this is the Go-observed HTTP request/response end-to-end latency, which is stored in
	// llm_classifications.latency_ms alongside the sidecar's own inference_ms in raw_response.
	start := time.Now()
	result, err := c.backend.Classify(ctx, messages, proto)
	latencyMS := int(time.Since(start).Milliseconds())

	if err != nil {
		c.mu.Lock()
		c.consecutiveFail++
		backoff := c.consecutiveFail
		c.mu.Unlock()

		if backoff > maxBackoffSec {
			backoff = maxBackoffSec
		}
		log.Printf("[Classify] %s error (backoff %ds): %v", c.backend.Name(), backoff, err)
		return false
	}
	result = sanitizeInferenceResult(result, proto)

	rawResponse := result.RawResponse
	llmLabel := result.Label
	confidence := result.Confidence

	// Get the heuristic majority label for comparison.
	heuristicLabel := c.majorityLabel(ctx, startNS, endNS)

	// Insert classification result.
	_, err = c.insertClassification(ctx, startNS, endNS, len(packets), result.ModelName,
		llmLabel, heuristicLabel, rawResponse, latencyMS, confidence)
	if err != nil {
		log.Printf("[Classify] Insert error: %v", err)
		return false
	}

	c.advanceHWM(endNS)

	if c.verbose {
		if result.HasSidecarInference {
			log.Printf("[Classify] Window [%d-%d] %d pkts -> %s (conf=%.2f, heuristic: %s, e2e=%dms, GB=%.2fms, schema=%s)",
				startNS, endNS, len(packets), llmLabel, confidence, heuristicLabel, latencyMS,
				result.SidecarInferenceMS, result.FeatureSchemaVersion)
		} else {
			log.Printf("[Classify] Window [%d-%d] %d pkts -> %s (conf=%.2f, heuristic: %s, %dms)",
				startNS, endNS, len(packets), llmLabel, confidence, heuristicLabel, latencyMS)
		}
	}

	return true
}

// getHWM returns the high-water-mark: the end of the last classified window.
// On first call, reads from the database.
func (c *Classifier) getHWM(ctx context.Context) (int64, error) {
	c.mu.Lock()
	if c.hwm > 0 {
		hwm := c.hwm
		c.mu.Unlock()
		return hwm, nil
	}
	c.mu.Unlock()

	// Check if we have prior classifications.
	var maxEnd int64
	err := c.pool.QueryRow(ctx,
		`SELECT COALESCE(MAX(window_end_ns), 0) FROM llm_classifications`).
		Scan(&maxEnd)
	if err != nil {
		return 0, fmt.Errorf("query max window_end_ns: %w", err)
	}

	if maxEnd > 0 {
		c.mu.Lock()
		c.hwm = maxEnd
		c.mu.Unlock()
		return maxEnd, nil
	}

	// No prior classifications — start from the earliest packet.
	var minTS int64
	err = c.pool.QueryRow(ctx,
		`SELECT COALESCE(MIN(timestamp_ns), 0) FROM coap_packets WHERE is_dropped = false`).
		Scan(&minTS)
	if err != nil {
		return 0, fmt.Errorf("query min timestamp_ns: %w", err)
	}

	if minTS == 0 {
		return 0, fmt.Errorf("no packets in database yet")
	}

	c.mu.Lock()
	c.hwm = minTS
	c.mu.Unlock()
	return minTS, nil
}

func (c *Classifier) advanceHWM(endNS int64) {
	c.mu.Lock()
	if endNS > c.hwm {
		c.hwm = endNS
	}
	c.mu.Unlock()
}

// fetchPackets retrieves packets for a window, sorted by timestamp.
func (c *Classifier) fetchPackets(ctx context.Context, startNS, endNS int64) ([]flowPacket, error) {
	rows, err := c.pool.Query(ctx, `
		SELECT timestamp_ns, ip_src, ip_dst, udp_src_port, udp_dst_port,
		       protocols, frame_len, coap_code,
		       tcp_src_port, tcp_dst_port, tcp_flags, tcp_len,
		       mqtt_msg_type, mqtt_qos, mqtt_kalive, mqtt_msg_id
		FROM coap_packets
		WHERE timestamp_ns >= $1 AND timestamp_ns < $2
		  AND is_dropped = false
		ORDER BY timestamp_ns`,
		startNS, endNS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var packets []flowPacket
	for rows.Next() {
		var p flowPacket
		var ipSrc, ipDst, protocols, tcpFlags, mqttMsgType, coapCode *string
		var udpSrc, udpDst, frameLen, tcpSrc, tcpDst, tcpLen, mqttQoS, mqttKalive, mqttMsgID *int

		if err := rows.Scan(
			&p.TimestampNS, &ipSrc, &ipDst, &udpSrc, &udpDst,
			&protocols, &frameLen, &coapCode,
			&tcpSrc, &tcpDst, &tcpFlags, &tcpLen,
			&mqttMsgType, &mqttQoS, &mqttKalive, &mqttMsgID,
		); err != nil {
			return nil, err
		}
		if coapCode != nil {
			p.CoAPCode = *coapCode
		}
		if tcpLen != nil {
			p.TCPLen = *tcpLen
		}

		if ipSrc != nil {
			p.IPSrc = *ipSrc
		}
		if ipDst != nil {
			p.IPDst = *ipDst
		}
		if udpSrc != nil {
			p.UDPSrcPort = *udpSrc
		}
		if udpDst != nil {
			p.UDPDstPort = *udpDst
		}
		if protocols != nil {
			p.Protocols = *protocols
		}
		if frameLen != nil {
			p.FrameLen = *frameLen
		}
		if tcpSrc != nil {
			p.TCPSrcPort = *tcpSrc
		}
		if tcpDst != nil {
			p.TCPDstPort = *tcpDst
		}
		if tcpFlags != nil {
			p.TCPFlags = *tcpFlags
		}
		if mqttMsgType != nil {
			p.MQTTMsgType = *mqttMsgType
		}
		if mqttQoS != nil {
			p.MQTTQoS = *mqttQoS
		}
		if mqttKalive != nil {
			p.MQTTKeepalive = *mqttKalive
		}
		if mqttMsgID != nil {
			p.MQTTMsgID = *mqttMsgID
		}

		packets = append(packets, p)
	}
	return packets, rows.Err()
}

// majorityLabel returns the window's ground-truth label from the per-packet labels.
// Ground truth is ATTACK-PRESENCE, not raw majority: if the window contains any attack-class
// packets (CoAP Amplification / MQTT DoS / MQTT Malformed Data) it returns the most frequent
// attack class; otherwise the overall majority (Benign / Other). Raw majority is dilutable —
// the paired-decoy amplification interleaves small GETs that the gateway labels "Benign", so a
// few benign-shaped decoys (plus benign sensor traffic) can outnumber the malicious responses
// and flip the window to "Benign" even though it is plainly an attack. Attack-presence makes the
// dashboard's ground-truth column robust to that dilution so the evasion is visible (GT=attack
// while the model says Benign). This value is retained for display and evaluation only.
func (c *Classifier) majorityLabel(ctx context.Context, startNS, endNS int64) string {
	rows, err := c.pool.Query(ctx, `
		SELECT label, COUNT(*) AS n FROM coap_packets
		WHERE timestamp_ns >= $1 AND timestamp_ns < $2
		  AND is_dropped = false
		GROUP BY label
		ORDER BY n DESC, label ASC`,
		startNS, endNS)
	if err != nil {
		return ""
	}
	defer rows.Close()

	isAttack := map[string]bool{"CoAP Amplification": true, "MQTT DoS": true, "MQTT Malformed Data": true, "TCP Scan": true, "Telnet Brute Force": true}
	var overall, bestAttack string
	var bestAttackCount int64
	for rows.Next() {
		var label string
		var n int64
		if err := rows.Scan(&label, &n); err != nil {
			return ""
		}
		if overall == "" {
			overall = label // most frequent overall (ordered by count desc)
		}
		if isAttack[label] && n > bestAttackCount {
			bestAttackCount, bestAttack = n, label
		}
	}
	if bestAttack != "" {
		return bestAttack
	}
	return overall
}

// insertClassification writes a single classification result and returns the new row ID.
func (c *Classifier) insertClassification(
	ctx context.Context,
	startNS, endNS int64,
	packetCount int,
	modelName, llmLabel, heuristicLabel, rawResponse string,
	latencyMS int,
	confidence float64,
) (int64, error) {
	var id int64
	err := c.pool.QueryRow(ctx, `
		INSERT INTO llm_classifications
			(window_start_ns, window_end_ns, packet_count, llm_label,
			 heuristic_label, raw_response, classified_at, model_name, latency_ms, confidence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id`,
		startNS, endNS, packetCount, llmLabel,
		heuristicLabel, rawResponse, time.Now().UnixNano(), modelName, latencyMS, confidence).
		Scan(&id)
	return id, err
}

// generate calls the Eino ChatModel. It remains available for LLM-path tests; GB classifiers do
// not initialise an Eino model and must use their HTTP backend instead.
func (c *Classifier) generate(ctx context.Context, messages []*schema.Message) (*schema.Message, error) {
	if c.model == nil {
		return nil, fmt.Errorf("classify: generate is unavailable with a non-LLM backend")
	}
	return c.model.Generate(ctx, messages)
}
