package classify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/schema"

	"iot-dashboard/internal/config"
)

const (
	classifierBackendLLM = "llm"
	classifierBackendGB  = "gb"

	// GBFeatureSchemaVersion is the parser/schema contract shared by the deployed sidecar and
	// the persisted parity-safe GB bundles. A response for another schema is not safe to serve.
	GBFeatureSchemaVersion = "parity_v1"

	gbPredictPath      = "/predict"
	gbHTTPTimeout      = 5 * time.Second
	maxGBResponseBytes = 1 << 20 // Reject oversized sidecar responses before storing raw_response.
)

// inferenceResult is the backend-neutral result written to llm_classifications. RawResponse is
// deliberately preserved: for LLM it is generated text, while for GB it is the exact sidecar JSON.
type inferenceResult struct {
	Label                string
	Confidence           float64
	ModelName            string
	RawResponse          string
	SidecarInferenceMS   float64
	HasSidecarInference  bool
	FeatureSchemaVersion string
}

// inferenceBackend receives the already-built prompt. This keeps protocol routing and exact prompt
// construction in the Go pipeline while allowing only the inference implementation to vary.
type inferenceBackend interface {
	Classify(ctx context.Context, messages []*schema.Message, proto PromptProto) (inferenceResult, error)
	Name() string
}

// newClassifierBackend selects the configured inference backend. An empty backend preserves the
// historical LLM behavior for callers that construct config.Config directly.
func newClassifierBackend(ctx context.Context, cfg *config.Config) (inferenceBackend, *openai.ChatModel, error) {
	backend := strings.ToLower(strings.TrimSpace(cfg.ClassifierBackend))
	if backend == "" {
		backend = classifierBackendLLM
	}

	switch backend {
	case classifierBackendLLM:
		llm, err := newLLMBackend(ctx, cfg)
		if err != nil {
			return nil, nil, err
		}
		return llm, llm.model, nil
	case classifierBackendGB:
		gb, err := newGBHTTPBackend(cfg.GBClassifierURL, nil)
		if err != nil {
			return nil, nil, err
		}
		return gb, nil, nil
	default:
		return nil, nil, fmt.Errorf("classify: unsupported CLASSIFIER_BACKEND %q (want %q or %q)",
			cfg.ClassifierBackend, classifierBackendLLM, classifierBackendGB)
	}
}

type llmBackend struct {
	model     *openai.ChatModel
	modelName string
}

func newLLMBackend(ctx context.Context, cfg *config.Config) (*llmBackend, error) {
	temperature := float32(0.0)
	// 256 (not 128): the deployed combined8 model emits a longer reason-first CoT
	// (marker/port/signal-token grounding) that exceeds 128 tokens and would otherwise be
	// truncated before the trailing "Label", causing mis-parsed classifications.
	maxTokens := 256

	model, err := openai.NewChatModel(ctx, &openai.ChatModelConfig{
		BaseURL:     cfg.LLMBaseURL,
		Model:       cfg.LLMModel,
		APIKey:      "not-needed",
		Temperature: &temperature,
		MaxTokens:   &maxTokens,
		ExtraFields: map[string]any{
			"chat_template_kwargs": map[string]any{
				"enable_thinking": false,
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("classify: init LLM model: %w", err)
	}

	return &llmBackend{model: model, modelName: cfg.LLMModel}, nil
}

func (b *llmBackend) Classify(ctx context.Context, messages []*schema.Message, _ PromptProto) (inferenceResult, error) {
	resp, err := b.model.Generate(ctx, messages)
	if err != nil {
		return inferenceResult{}, err
	}
	parsed := Parse(resp.Content)
	return inferenceResult{
		Label:       parsed.Label,
		Confidence:  parsed.Confidence,
		ModelName:   b.modelName,
		RawResponse: resp.Content,
	}, nil
}

func (b *llmBackend) Name() string { return b.modelName }

// gbSidecarRequest is intentionally limited to the already-rendered prompt and routed protocol.
// It never sends labels, packet metadata, or raw database-only fields to the sidecar.
type gbSidecarRequest struct {
	Proto   string `json:"proto"`
	Content string `json:"content"`
}

// gbSidecarResponse is the v1 serving contract. The JSON body itself is saved verbatim in
// llm_classifications.raw_response; these typed fields are used only after strict validation.
type gbSidecarResponse struct {
	Label                string   `json:"label"`
	Confidence           *float64 `json:"confidence"`
	ModelName            string   `json:"model_name"`
	InferenceMS          *float64 `json:"inference_ms"`
	FeatureSchemaVersion string   `json:"feature_schema_version"`
}

type gbHTTPBackend struct {
	endpoint string
	client   *http.Client
}

// newGBHTTPBackend creates an HTTP client for a GB sidecar base URL. The configured value is a
// base URL by convention (for example http://gb-classifier:8090); this backend posts to /predict.
// Supplying a URL already ending in /predict is accepted to make local debugging less surprising.
func newGBHTTPBackend(baseURL string, client *http.Client) (*gbHTTPBackend, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil, fmt.Errorf("classify: GB_CLASSIFIER_URL is required when CLASSIFIER_BACKEND=gb")
	}

	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("classify: invalid GB_CLASSIFIER_URL %q (want absolute http(s) base URL)", baseURL)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("classify: GB_CLASSIFIER_URL must not contain a query or fragment")
	}

	path := strings.TrimRight(u.Path, "/")
	if path != gbPredictPath {
		path += gbPredictPath
	}
	u.Path = path
	u.RawPath = ""

	if client == nil {
		client = &http.Client{Timeout: gbHTTPTimeout}
	}
	return &gbHTTPBackend{endpoint: u.String(), client: client}, nil
}

func (b *gbHTTPBackend) Classify(ctx context.Context, messages []*schema.Message, proto PromptProto) (inferenceResult, error) {
	if len(messages) != 1 || messages[0] == nil || messages[0].Content == "" {
		return inferenceResult{}, fmt.Errorf("classify: GB backend requires exactly one non-empty BuildPrompt message")
	}

	protoName, err := gbProtoName(proto)
	if err != nil {
		return inferenceResult{}, err
	}
	payload, err := json.Marshal(gbSidecarRequest{Proto: protoName, Content: messages[0].Content})
	if err != nil {
		return inferenceResult{}, fmt.Errorf("classify: encode GB sidecar request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.endpoint, bytes.NewReader(payload))
	if err != nil {
		return inferenceResult{}, fmt.Errorf("classify: build GB sidecar request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := b.client.Do(req)
	if err != nil {
		return inferenceResult{}, fmt.Errorf("classify: GB sidecar request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGBResponseBytes+1))
	if err != nil {
		return inferenceResult{}, fmt.Errorf("classify: read GB sidecar response: %w", err)
	}
	if len(body) > maxGBResponseBytes {
		return inferenceResult{}, fmt.Errorf("classify: GB sidecar response exceeds %d bytes", maxGBResponseBytes)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return inferenceResult{}, fmt.Errorf("classify: GB sidecar returned HTTP %d", resp.StatusCode)
	}

	var decoded gbSidecarResponse
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&decoded); err != nil {
		return inferenceResult{}, fmt.Errorf("classify: decode GB sidecar response: %w", err)
	}
	// Reject a valid JSON object followed by another object or trailing garbage.
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return inferenceResult{}, fmt.Errorf("classify: GB sidecar response contains multiple JSON values")
		}
		return inferenceResult{}, fmt.Errorf("classify: malformed trailing GB sidecar response: %w", err)
	}
	if err := validateGBSidecarResponse(decoded, proto); err != nil {
		return inferenceResult{}, err
	}

	return inferenceResult{
		Label:                decoded.Label,
		Confidence:           *decoded.Confidence,
		ModelName:            strings.TrimSpace(decoded.ModelName),
		RawResponse:          string(body),
		SidecarInferenceMS:   *decoded.InferenceMS,
		HasSidecarInference:  true,
		FeatureSchemaVersion: decoded.FeatureSchemaVersion,
	}, nil
}

func (b *gbHTTPBackend) Name() string { return "gb-sidecar@" + b.endpoint }

func gbProtoName(proto PromptProto) (string, error) {
	switch proto {
	case PromptCoAP:
		return "coap", nil
	case PromptMQTT:
		return "mqtt", nil
	case PromptTCP:
		return "tcp", nil
	default:
		return "", fmt.Errorf("classify: unknown routed protocol %d for GB sidecar", proto)
	}
}

func validateGBSidecarResponse(response gbSidecarResponse, proto PromptProto) error {
	if !validLabelForProto(response.Label, proto) {
		return fmt.Errorf("classify: GB sidecar returned invalid label %q for routed protocol %d", response.Label, proto)
	}
	if response.Confidence == nil || !validProbability(*response.Confidence) {
		return fmt.Errorf("classify: GB sidecar returned invalid confidence")
	}
	if strings.TrimSpace(response.ModelName) == "" {
		return fmt.Errorf("classify: GB sidecar response is missing model_name")
	}
	if response.InferenceMS == nil || math.IsNaN(*response.InferenceMS) || math.IsInf(*response.InferenceMS, 0) || *response.InferenceMS < 0 {
		return fmt.Errorf("classify: GB sidecar returned invalid inference_ms")
	}
	if response.FeatureSchemaVersion != GBFeatureSchemaVersion {
		return fmt.Errorf("classify: GB sidecar returned unsupported feature_schema_version %q (want %q)",
			response.FeatureSchemaVersion, GBFeatureSchemaVersion)
	}
	return nil
}

func validProbability(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 1
}

func validLabelForProto(label string, proto PromptProto) bool {
	var allowed map[string]struct{}
	switch proto {
	case PromptCoAP:
		allowed = map[string]struct{}{
			"Benign": {}, "CoAP Amplification": {}, "Other": {},
		}
	case PromptMQTT:
		allowed = map[string]struct{}{
			"Benign": {}, "MQTT DoS": {}, "MQTT Malformed Data": {}, "Other": {},
		}
	case PromptTCP:
		allowed = map[string]struct{}{
			"Benign": {}, "TCP Scan": {}, "Telnet Brute Force": {}, "Other": {},
		}
	default:
		return false
	}
	_, ok := allowed[label]
	return ok
}

// sanitizeInferenceResult prevents a backend from assigning a label from the
// wrong protocol family or persisting an invalid probability. The strict GB
// decoder rejects these cases earlier; this additionally protects free-form LLM
// output and any future backend implementation.
func sanitizeInferenceResult(result inferenceResult, proto PromptProto) inferenceResult {
	if !validLabelForProto(result.Label, proto) {
		result.Label = "Other"
		result.Confidence = 0
		return result
	}
	if !validProbability(result.Confidence) {
		result.Confidence = 0
	}
	return result
}
