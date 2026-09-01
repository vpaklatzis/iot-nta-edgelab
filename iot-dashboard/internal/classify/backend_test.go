package classify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"iot-dashboard/internal/config"
)

const validGBSidecarJSON = `{"label":"MQTT DoS","confidence":0.97,"model_name":"gb-parity-v1","inference_ms":0.31,"feature_schema_version":"parity_v1"}`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func mockGBBackend(t *testing.T, responder roundTripFunc) *gbHTTPBackend {
	t.Helper()
	backend, err := newGBHTTPBackend("http://gb-classifier:8090", &http.Client{Transport: responder})
	if err != nil {
		t.Fatalf("newGBHTTPBackend: %v", err)
	}
	return backend
}

func mockGBResponse(req *http.Request, statusCode int, body string) *http.Response {
	return &http.Response{
		StatusCode: statusCode,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestGBHTTPBackendPostsExactBuiltPrompt(t *testing.T) {
	flowText := "<FLOW_SUMMARY>\nrate=HIGH\n<FLOW_SUMMARY_END>\n<FLOW_START>\n<FLOW_END>"
	messages := BuildPrompt(flowText, PromptMQTT)
	if len(messages) != 1 {
		t.Fatalf("BuildPrompt returned %d messages, want one", len(messages))
	}

	backend := mockGBBackend(t, func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/predict" {
			t.Errorf("path = %q, want /predict", r.URL.Path)
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			t.Errorf("Content-Type = %q, want application/json", r.Header.Get("Content-Type"))
		}

		var payload map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if len(payload) != 2 || payload["proto"] == nil || payload["content"] == nil {
			t.Fatalf("request fields = %v, want only proto and content", payload)
		}
		var got gbSidecarRequest
		if err := json.Unmarshal(payload["proto"], &got.Proto); err != nil {
			t.Fatalf("decode proto: %v", err)
		}
		if err := json.Unmarshal(payload["content"], &got.Content); err != nil {
			t.Fatalf("decode content: %v", err)
		}
		if got.Proto != "mqtt" {
			t.Errorf("proto = %q, want mqtt", got.Proto)
		}
		if got.Content != messages[0].Content {
			t.Errorf("sidecar content differs from BuildPrompt()[0].Content\n--- got ---\n%s\n--- want ---\n%s", got.Content, messages[0].Content)
		}
		if strings.Contains(got.Content, "MQTT DoS") && !strings.Contains(got.Content, flowText) {
			t.Errorf("request unexpectedly omitted rendered flow text")
		}

		return mockGBResponse(r, http.StatusOK, validGBSidecarJSON), nil
	})
	got, err := backend.Classify(context.Background(), messages, PromptMQTT)
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}
	if got.Label != "MQTT DoS" || got.Confidence != 0.97 || got.ModelName != "gb-parity-v1" {
		t.Errorf("unexpected result: %+v", got)
	}
	if got.RawResponse != validGBSidecarJSON {
		t.Errorf("raw response = %q, want exact sidecar JSON", got.RawResponse)
	}
	if !got.HasSidecarInference || got.SidecarInferenceMS != 0.31 || got.FeatureSchemaVersion != GBFeatureSchemaVersion {
		t.Errorf("missing sidecar provenance: %+v", got)
	}
}

func TestGBHTTPBackendFailsClosed(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		body       string
	}{
		{"non-2xx", http.StatusServiceUnavailable, validGBSidecarJSON},
		{"invalid-json", http.StatusOK, `{`},
		{"multiple-json-values", http.StatusOK, validGBSidecarJSON + validGBSidecarJSON},
		{"unknown-label", http.StatusOK, strings.Replace(validGBSidecarJSON, `"MQTT DoS"`, `"MQTT Brute Force"`, 1)},
		{"wrong-protocol-label", http.StatusOK, strings.Replace(validGBSidecarJSON, `"MQTT DoS"`, `"CoAP Amplification"`, 1)},
		{"missing-model", http.StatusOK, strings.Replace(validGBSidecarJSON, `"model_name":"gb-parity-v1"`, `"model_name":""`, 1)},
		{"invalid-confidence", http.StatusOK, strings.Replace(validGBSidecarJSON, `"confidence":0.97`, `"confidence":1.01`, 1)},
		{"missing-inference-time", http.StatusOK, strings.Replace(validGBSidecarJSON, `,"inference_ms":0.31`, "", 1)},
		{"unsupported-schema", http.StatusOK, strings.Replace(validGBSidecarJSON, `"parity_v1"`, `"parity_v2"`, 1)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend := mockGBBackend(t, func(r *http.Request) (*http.Response, error) {
				return mockGBResponse(r, tc.statusCode, tc.body), nil
			})
			if _, err := backend.Classify(context.Background(), BuildPrompt("flow", PromptMQTT), PromptMQTT); err == nil {
				t.Fatal("Classify accepted malformed or unsafe sidecar response")
			}
		})
	}
}

func TestGBBackendURLAndSelection(t *testing.T) {
	backend, err := newGBHTTPBackend("http://gb-classifier:8090/nested/", nil)
	if err != nil {
		t.Fatalf("newGBHTTPBackend(base): %v", err)
	}
	if got, want := backend.endpoint, "http://gb-classifier:8090/nested/predict"; got != want {
		t.Errorf("endpoint = %q, want %q", got, want)
	}

	backend, err = newGBHTTPBackend("http://gb-classifier:8090/predict", nil)
	if err != nil {
		t.Fatalf("newGBHTTPBackend(endpoint): %v", err)
	}
	if got, want := backend.endpoint, "http://gb-classifier:8090/predict"; got != want {
		t.Errorf("endpoint = %q, want %q", got, want)
	}
	backend, err = newGBHTTPBackend("http://gb-classifier:8090/predict/", nil)
	if err != nil {
		t.Fatalf("newGBHTTPBackend(endpoint trailing slash): %v", err)
	}
	if got, want := backend.endpoint, "http://gb-classifier:8090/predict"; got != want {
		t.Errorf("endpoint = %q, want %q", got, want)
	}

	for _, raw := range []string{"", "gb-classifier:8090", "ftp://gb-classifier:8090", "http://gb-classifier:8090?x=1"} {
		if _, err := newGBHTTPBackend(raw, nil); err == nil {
			t.Errorf("newGBHTTPBackend(%q) succeeded, want error", raw)
		}
	}

	selected, model, err := newClassifierBackend(context.Background(), &config.Config{
		ClassifierBackend: "GB",
		GBClassifierURL:   "http://gb-classifier:8090",
	})
	if err != nil {
		t.Fatalf("newClassifierBackend(gb): %v", err)
	}
	if _, ok := selected.(*gbHTTPBackend); !ok {
		t.Errorf("backend type = %T, want *gbHTTPBackend", selected)
	}
	if model != nil {
		t.Error("GB backend unexpectedly initialised an LLM model")
	}

	if _, _, err := newClassifierBackend(context.Background(), &config.Config{ClassifierBackend: "other"}); err == nil {
		t.Error("unknown backend was accepted")
	}
}

func TestGBLabelContractIsPerProtocol(t *testing.T) {
	cases := []struct {
		proto PromptProto
		label string
		want  bool
	}{
		{PromptCoAP, "CoAP Amplification", true},
		{PromptCoAP, "MQTT DoS", false},
		{PromptMQTT, "MQTT Malformed Data", true},
		{PromptMQTT, "TCP Scan", false},
		{PromptTCP, "Telnet Brute Force", true},
		{PromptTCP, "Benign", true},
		{PromptTCP, "MQTT Brute Force", false},
	}
	for _, tc := range cases {
		if got := validLabelForProto(tc.label, tc.proto); got != tc.want {
			t.Errorf("validLabelForProto(%q, %d) = %t, want %t", tc.label, tc.proto, got, tc.want)
		}
	}
}

func TestSanitizeInferenceResultForProtocol(t *testing.T) {
	wrongProtocol := sanitizeInferenceResult(inferenceResult{
		Label:      "MQTT DoS",
		Confidence: 0.99,
	}, PromptCoAP)
	if wrongProtocol.Label != "Other" || wrongProtocol.Confidence != 0 {
		t.Fatalf("wrong-protocol result = %+v, want Other with zero confidence", wrongProtocol)
	}

	invalidConfidence := sanitizeInferenceResult(inferenceResult{
		Label:      "TCP Scan",
		Confidence: 1.5,
	}, PromptTCP)
	if invalidConfidence.Label != "TCP Scan" || invalidConfidence.Confidence != 0 {
		t.Fatalf("invalid-confidence result = %+v", invalidConfidence)
	}
}
