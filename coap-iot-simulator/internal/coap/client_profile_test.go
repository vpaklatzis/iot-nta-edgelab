package coap

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"coap-iot-simulator/internal/sensors"
)

func profileClient(profile string, seed int64) *SensorClient {
	return NewClient("127.0.0.1", 5683, 1, ClientOpts{
		Seed: seed, PayloadProfile: profile,
	}, nil, false)
}

func TestExplicitBenignPayloadPathsAreDeterministicAndBounded(t *testing.T) {
	for _, tc := range []struct {
		profile string
		min     int
		max     int
	}{{"small", 64, 127}, {"large", 600, 1199}} {
		a := profileClient(tc.profile, 42)
		b := profileClient(tc.profile, 42)
		for i := 0; i < 50; i++ {
			pathA := a.responsePath("sensors", "temperature")
			pathB := b.responsePath("sensors", "temperature")
			if !reflect.DeepEqual(pathA, pathB) {
				t.Fatalf("%s paths diverged for the same seed: %v != %v", tc.profile, pathA, pathB)
			}
			n, ok := sensors.CampaignPayloadLength("/" + strings.Join(pathA, "/"))
			if !ok || n < tc.min || n > tc.max {
				t.Fatalf("%s path %v requested length %d (ok=%v), want [%d,%d]",
					tc.profile, pathA, n, ok, tc.min, tc.max)
			}
		}
	}
}

func TestMixedBenignPayloadProfilePreservesLegacyPath(t *testing.T) {
	legacy := []string{"sensors", "temperature"}
	for _, profile := range []string{"", "mixed"} {
		client := profileClient(profile, 42)
		if got := client.responsePath(legacy...); !reflect.DeepEqual(got, legacy) {
			t.Fatalf("profile %q path = %v, want legacy %v", profile, got, legacy)
		}
	}
}

func TestLocalServerContractReturnsRequestedPayloadLength(t *testing.T) {
	client := profileClient("large", 73)
	segments := client.responsePath("sensors", "temperature")
	request := NewGETRequest(1, []byte{1}, segments...)
	n, ok := sensors.CampaignPayloadLength(request.URIPath())
	if !ok {
		t.Fatalf("encoded request path did not match campaign contract: %q", request.URIPath())
	}
	payload := sensors.ReadingByPathRNG(request.URIPath(), rand.New(rand.NewSource(1)))
	if len(payload) != n {
		t.Fatalf("local response payload length = %d, requested %d", len(payload), n)
	}
}
