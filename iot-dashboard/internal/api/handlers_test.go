package api

import (
	"net/url"
	"strings"
	"testing"
)

func TestPacketWhereUsesHalfOpenTimeRange(t *testing.T) {
	where, args := packetWhere(url.Values{"from_ns": {"100"}, "to_ns": {"200"}})
	if !strings.Contains(where, "timestamp_ns >= $1") || !strings.Contains(where, "timestamp_ns < $2") {
		t.Fatalf("packetWhere() = %q, want half-open bounds", where)
	}
	if len(args) != 2 || args[0] != int64(100) || args[1] != int64(200) {
		t.Fatalf("packetWhere() args = %#v", args)
	}
}

func TestClassificationWhereUsesHalfOpenTimeRange(t *testing.T) {
	where, args := classificationWhere(url.Values{"from_ns": {"100"}, "to_ns": {"200"}})
	if !strings.Contains(where, "window_start_ns >= $1") || !strings.Contains(where, "window_start_ns < $2") {
		t.Fatalf("classificationWhere() = %q, want half-open bounds", where)
	}
	if len(args) != 2 || args[0] != int64(100) || args[1] != int64(200) {
		t.Fatalf("classificationWhere() args = %#v", args)
	}
}
