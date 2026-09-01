package classify

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

var jsonObjectRe = regexp.MustCompile(`\{[^}]+\}`)

// labelFieldRe extracts the Label value from truncated JSON where the closing
// brace is missing (e.g. `{"Label": "Benign", "Explanation": "...` cut off).
var labelFieldRe = regexp.MustCompile(`"Label"\s*:\s*"([^"]+)"`)

// confidenceFieldRe extracts the Confidence value from truncated JSON.
var confidenceFieldRe = regexp.MustCompile(`"Confidence"\s*:\s*([-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?)`)
var confidenceKeyRe = regexp.MustCompile(`"Confidence"\s*:`)

// ParseResult holds the extracted label and confidence score from model output.
type ParseResult struct {
	Label      string
	Confidence float64
}

// Parse extracts the predicted label and confidence score from model output.
// Tries JSON parsing first, then partial-JSON field extraction, then keyword fallback.
func Parse(modelOutput string) ParseResult {
	// 1. Try to find and parse a complete JSON object.
	if m := jsonObjectRe.FindString(modelOutput); m != "" {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(m), &parsed); err == nil {
			label := normalizeLabel(stringVal(parsed["Label"]))
			// The deployed combined8 (5-class) model emits reason-first {Explanation, Label}
			// with NO Confidence field, so this defaults to 0.85. Mitigation tiering
			// in mitigate/detector.go treats 0.85 as "rate_limit" for CoAP Amplification.
			confidence := parsedConfidence(parsed)
			return ParseResult{Label: label, Confidence: confidence}
		}
	}

	// 2. Partial JSON: extract Label and Confidence individually.
	label := ""
	confidence := 0.85

	if m := labelFieldRe.FindStringSubmatch(modelOutput); len(m) > 1 {
		label = normalizeLabel(m[1])
	}
	if m := confidenceFieldRe.FindStringSubmatch(modelOutput); len(m) > 1 {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil {
			if validProbability(f) {
				confidence = f
			} else {
				confidence = 0
			}
		}
	} else if confidenceKeyRe.MatchString(modelOutput) {
		// The field is present but not a valid JSON number (for example NaN).
		confidence = 0
	}
	if label != "" {
		return ParseResult{Label: label, Confidence: confidence}
	}

	// 3. Keyword fallback on full output.
	lower := strings.ToLower(modelOutput)
	switch {
	case strings.Contains(lower, "mqtt dos") || strings.Contains(lower, "connect flood"):
		return ParseResult{Label: "MQTT DoS", Confidence: confidence}
	case strings.Contains(lower, "slowite") || strings.Contains(lower, "slow connect"):
		return ParseResult{Label: "MQTT SlowITe", Confidence: confidence}
	case strings.Contains(lower, "malformed") || strings.Contains(lower, "truncated connect"):
		return ParseResult{Label: "MQTT Malformed Data", Confidence: confidence}
	// Telnet/TCP-scan must precede the generic "brute force" => MQTT Brute Force case below.
	case strings.Contains(lower, "telnet"):
		return ParseResult{Label: "Telnet Brute Force", Confidence: confidence}
	case strings.Contains(lower, "tcp scan") || strings.Contains(lower, "port scan") || strings.Contains(lower, "network scan"):
		return ParseResult{Label: "TCP Scan", Confidence: confidence}
	case strings.Contains(lower, "brute force") || strings.Contains(lower, "credential"):
		return ParseResult{Label: "MQTT Brute Force", Confidence: confidence}
	case strings.Contains(lower, "publish flood") || strings.Contains(lower, "mqtt flood"):
		return ParseResult{Label: "MQTT Publish Flood", Confidence: confidence}
	case strings.Contains(lower, "coap amplification"),
		strings.Contains(lower, "coap amp"),
		strings.Contains(lower, "amplification attack"):
		return ParseResult{Label: "CoAP Amplification", Confidence: confidence}
	case strings.Contains(lower, "benign") && !strings.Contains(lower, "not benign"),
		strings.Contains(lower, "no anomaly"),
		strings.Contains(lower, "no anomalous"):
		return ParseResult{Label: "Benign", Confidence: confidence}
	}

	// Conservative default.
	return ParseResult{Label: "Other", Confidence: confidence}
}

// ParseLabel is a convenience wrapper that returns only the label string.
func ParseLabel(modelOutput string) string {
	return Parse(modelOutput).Label
}

// normalizeLabel maps a raw label string to one of the canonical labels.
func normalizeLabel(label string) string {
	lower := strings.ToLower(label)
	switch {
	case strings.Contains(lower, "mqtt dos") || strings.Contains(lower, "mqtt denial"):
		return "MQTT DoS"
	case strings.Contains(lower, "slowite"):
		return "MQTT SlowITe"
	case strings.Contains(lower, "malformed"):
		return "MQTT Malformed Data"
	// Telnet/TCP-scan must precede the generic "brute" => MQTT Brute Force case ("Telnet Brute
	// Force" contains "brute"), and "scan" must precede the Benign default.
	case strings.Contains(lower, "telnet"):
		return "Telnet Brute Force"
	case strings.Contains(lower, "scan"):
		return "TCP Scan"
	case strings.Contains(lower, "brute"):
		return "MQTT Brute Force"
	case strings.Contains(lower, "publish flood") || strings.Contains(lower, "mqtt flood"):
		return "MQTT Publish Flood"
	case strings.Contains(label, "CoAP") || strings.Contains(lower, "amplification"):
		return "CoAP Amplification"
	case strings.Contains(lower, "benign"):
		return "Benign"
	case strings.Contains(lower, "other"):
		// 4-class Combined4: generic/unmodeled anomaly (non-CoAP flood, scan, brute force).
		return "Other"
	default:
		return "Other"
	}
}

func stringVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func parsedConfidence(parsed map[string]any) float64 {
	raw, exists := parsed["Confidence"]
	if !exists {
		return 0.85
	}
	n, ok := raw.(float64)
	if !ok || !validProbability(n) {
		return 0
	}
	return n
}
