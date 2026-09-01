package classify

import (
	"testing"

	"iot-dashboard/internal/config"
)

func TestParseUsesOtherForUnknownOrMalformedOutput(t *testing.T) {
	for _, output := range []string{
		`{"Label":"unexpected class","Confidence":0.9}`,
		`{"Explanation":"truncated response"`,
		`model returned no structured answer`,
		`traffic is abnormal`,
		`not benign but the class is unknown`,
	} {
		if got := Parse(output).Label; got != "Other" {
			t.Errorf("Parse(%q).Label = %q, want Other", output, got)
		}
	}
}

func TestParseValidatesConfidence(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   float64
	}{
		{name: "missing uses model default", output: `{"Label":"Benign"}`, want: 0.85},
		{name: "valid", output: `{"Label":"Benign","Confidence":0.73}`, want: 0.73},
		{name: "above one", output: `{"Label":"Benign","Confidence":1.2}`, want: 0},
		{name: "negative", output: `{"Label":"Benign","Confidence":-0.1}`, want: 0},
		{name: "non finite", output: `{"Label":"Benign","Confidence":NaN}`, want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Parse(tt.output).Confidence; got != tt.want {
				t.Fatalf("Parse().Confidence = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewClassifierRejectsNonPositiveInterval(t *testing.T) {
	for _, interval := range []string{"0s", "-1s"} {
		t.Run(interval, func(t *testing.T) {
			_, err := NewClassifier(testClassifierConfig(interval), nil)
			if err == nil {
				t.Fatalf("NewClassifier() accepted ClassifyInterval %q", interval)
			}
		})
	}
}

func testClassifierConfig(interval string) *config.Config {
	return &config.Config{ClassifyInterval: interval}
}
