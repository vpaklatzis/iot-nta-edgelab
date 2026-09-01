package sensors

import (
	"strconv"
	"testing"
)

func TestCampaignPayloadPathIsExactAndBounded(t *testing.T) {
	for _, n := range []int{1, 64, 127, 600, 1199, MaxCampaignPayloadLen} {
		path := "/" + CampaignPayloadSegment + "/" + strconv.Itoa(n)
		gotN, ok := CampaignPayloadLength(path)
		if !ok || gotN != n {
			t.Fatalf("CampaignPayloadLength(%q) = (%d,%v)", path, gotN, ok)
		}
		if got := ReadingByPath(path); len(got) != n {
			t.Fatalf("ReadingByPath(%q) length = %d, want %d", path, len(got), n)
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
