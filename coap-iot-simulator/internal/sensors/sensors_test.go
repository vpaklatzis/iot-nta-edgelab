package sensors

import (
	"math/rand"
	"strconv"
	"testing"
)

func TestCampaignPayloadLengthAndReadingAreBounded(t *testing.T) {
	for _, n := range []int{1, 64, 127, 600, 1199, MaxCampaignPayloadLen} {
		path := "/" + CampaignPayloadSegment + "/" + strconv.Itoa(n)
		gotN, ok := CampaignPayloadLength(path)
		if !ok || gotN != n {
			t.Fatalf("CampaignPayloadLength(%q) = (%d,%v)", path, gotN, ok)
		}
		payload := ReadingByPathRNG(path, rand.New(rand.NewSource(7)))
		if len(payload) != n {
			t.Fatalf("ReadingByPathRNG(%q) length = %d, want %d", path, len(payload), n)
		}
	}
	for _, path := range []string{
		"/sensors/temperature", "/__nta_payload/0", "/__nta_payload/1201",
		"/__nta_payload/not-a-number", "/__nta_payload/64/extra",
	} {
		if _, ok := CampaignPayloadLength(path); ok {
			t.Fatalf("unsafe/legacy path unexpectedly matched: %q", path)
		}
	}
}
