package classify

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestCoAPDirectionBurstParity locks the CoAP rendering to the combined8 training format produced by
// the Python windower (prepare_stage2_data.format_window): consecutive-run burst aggregation + the
// <REQ>/<RESP> direction tag derived from coap.code (0.xx=REQ, else RESP), with IP anonymization.
func TestCoAPDirectionBurstParity(t *testing.T) {
	coap := "eth:ethertype:ip:udp:coap"
	pkts := []flowPacket{
		{TimestampNS: 0, IPSrc: "1.1.1.1", UDPSrcPort: 40000, IPDst: "2.2.2.2", UDPDstPort: 5683, Protocols: coap, FrameLen: 63, CoAPCode: "0.01"},
		{TimestampNS: 10_000_000, IPSrc: "1.1.1.1", UDPSrcPort: 40000, IPDst: "2.2.2.2", UDPDstPort: 5683, Protocols: coap, FrameLen: 63, CoAPCode: "0.01"},
		{TimestampNS: 20_000_000, IPSrc: "2.2.2.2", UDPSrcPort: 5683, IPDst: "1.1.1.1", UDPDstPort: 40000, Protocols: coap, FrameLen: 57, CoAPCode: "2.05"},
	}
	want := "<FLOW_START>\n" +
		"[0.01s] | <UDP:CoAP> | HOST_A:40000.0 -> HOST_B:5683.0 | Len: 63 | <REQ> <BURST: 2 pkts>\n" +
		"[0.02s] | <UDP:CoAP> | HOST_B:5683.0 -> HOST_A:40000.0 | Len: 57 | <RESP>\n" +
		"<FLOW_END>"
	if got := FormatFlowWindow(pkts, 0); got != want {
		t.Errorf("CoAP parity mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// TestCoAPRequestMethodParity proves the decoy's NON POST remains in the same
// deployed representation class as the historical GET. The formatter exposes
// request/response direction, not a request-method subtype.
func TestCoAPRequestMethodParity(t *testing.T) {
	const proto = "eth:ethertype:ip:udp:coap"
	base := flowPacket{
		TimestampNS: 10_000_000,
		IPSrc:       "1.1.1.1",
		UDPSrcPort:  40000,
		IPDst:       "2.2.2.2",
		UDPDstPort:  5683,
		Protocols:   proto,
		FrameLen:    63,
	}
	get := base
	get.CoAPCode = "0.01"
	post := base
	post.CoAPCode = "0.02"

	getText := FormatFlowWindow([]flowPacket{get}, 0)
	postText := FormatFlowWindow([]flowPacket{post}, 0)
	if getText != postText {
		t.Fatalf("GET and POST representations differ:\nGET:\n%s\nPOST:\n%s", getText, postText)
	}
	if !strings.Contains(postText, "| <REQ>") {
		t.Fatalf("POST representation lacks <REQ>:\n%s", postText)
	}
}

// TestMQTTSignalsLine verifies the MQTT <FLOW_SUMMARY> now carries the discrete 'signals:' token line
// the combined8 model was trained on (rate/payload/tiny/msg buckets).
func TestMQTTSignalsLine(t *testing.T) {
	mqtt := "eth:ethertype:ip:tcp:mqtt"
	pkts := []flowPacket{
		{TimestampNS: 0, IPSrc: "10.0.0.2", IPDst: "10.0.0.1", Protocols: mqtt, FrameLen: 40, TCPSrcPort: 50000, TCPDstPort: 1883, MQTTMsgType: "CONNECT", MQTTKeepalive: 60, TCPFlags: "0x0018"},
		{TimestampNS: 5_000_000, IPSrc: "10.0.0.3", IPDst: "10.0.0.1", Protocols: mqtt, FrameLen: 40, TCPSrcPort: 50001, TCPDstPort: 1883, MQTTMsgType: "CONNECT", MQTTKeepalive: 60, TCPFlags: "0x0018"},
		{TimestampNS: 10_000_000, IPSrc: "10.0.0.4", IPDst: "10.0.0.1", Protocols: mqtt, FrameLen: 40, TCPSrcPort: 50002, TCPDstPort: 1883, MQTTMsgType: "CONNECT", MQTTKeepalive: 60, TCPFlags: "0x0018"},
	}
	got := FormatFlowWindow(pkts, 0)
	for _, tok := range []string{"<FLOW_SUMMARY>", "signals: rate=", "payload=", "tiny=", "msg=CONNECT-HEAVY"} {
		if !strings.Contains(got, tok) {
			t.Errorf("MQTT summary missing %q:\n%s", tok, got)
		}
	}
}

// TestMQTTRateBoundaryHelpers locks the exact deployed 53/150 cuts and proves
// that the decimal text round-trips to the identical float without exponent
// notation. In particular, values just below a cut must not be rounded across
// it in the representation consumed by Python.
func TestMQTTRateBoundaryHelpers(t *testing.T) {
	tests := []struct {
		rate  float64
		token string
	}{
		{52, "NORMAL"},
		{52.75, "NORMAL"},
		{53, "ELEVATED"},
		{149, "ELEVATED"},
		{149.75, "ELEVATED"},
		{math.Nextafter(150, 0), "ELEVATED"},
		{150, "HIGH"},
		{151, "HIGH"},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("rate_%s", formatMQTTRate(test.rate)), func(t *testing.T) {
			if got := mqttRateToken(test.rate); got != test.token {
				t.Fatalf("mqttRateToken(%v)=%q, want %q", test.rate, got, test.token)
			}
			text := formatMQTTRate(test.rate)
			if strings.ContainsAny(text, "eE") {
				t.Fatalf("formatMQTTRate(%v) used exponent notation: %q", test.rate, text)
			}
			parsed, err := strconv.ParseFloat(text, 64)
			if err != nil {
				t.Fatalf("cannot parse formatMQTTRate(%v)=%q: %v", test.rate, text, err)
			}
			if parsed != test.rate {
				t.Fatalf("formatMQTTRate(%v) round-tripped as %v", test.rate, parsed)
			}
			if got := mqttRateToken(parsed); got != test.token {
				t.Fatalf("parsed token=%q, want %q for rendered rate %q", got, test.token, text)
			}
		})
	}
}

// TestMQTTRateBoundaryEndToEnd exercises the official FormatFlowWindow path.
// The header and signal annotation must expose byte-identical numeric text,
// and that text must remain on the same side of each cut as the signal token.
func TestMQTTRateBoundaryEndToEnd(t *testing.T) {
	tests := []struct {
		name       string
		targetRate float64
		packets    int
		token      string
	}{
		{"52", 52, 104, "NORMAL"},
		{"below_53", 52.75, 105, "NORMAL"},
		{"53", 53, 106, "ELEVATED"},
		{"149", 149, 298, "ELEVATED"},
		{"below_150", 149.75, 299, "ELEVATED"},
		{"150", 150, 300, "HIGH"},
		{"151", 151, 302, "HIGH"},
	}
	pattern := regexp.MustCompile(
		`(?m)^duration=[0-9.]+s \| packets=[0-9]+ \| rate=([0-9.]+) pkts/s\n` +
			`signals: rate=(NORMAL|ELEVATED|HIGH)\(([0-9.]+)/s\)`,
	)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// The first/last packet span determines the observed formatter rate.
			// Nanosecond rounding is retained in expectedRate, matching production.
			spanNS := int64(math.Round(float64(test.packets) / test.targetRate * 1e9))
			packets := make([]flowPacket, test.packets)
			for i := range packets {
				packets[i] = flowPacket{
					TimestampNS: int64(i) * spanNS / int64(test.packets-1),
					IPSrc:       "10.0.0.2",
					IPDst:       "10.0.0.1",
					Protocols:   "eth:ethertype:ip:tcp:mqtt",
					FrameLen:    40,
					TCPLen:      40,
					TCPSrcPort:  50000,
					TCPDstPort:  1883,
					TCPFlags:    "0x0018",
					MQTTMsgType: "CONNECT",
				}
			}
			got := FormatFlowWindow(packets, 0)
			match := pattern.FindStringSubmatch(got)
			if match == nil {
				t.Fatalf("MQTT summary lacks canonical rate fields:\n%s", got)
			}
			if match[1] != match[3] {
				t.Fatalf("header rate %q differs from signal rate %q", match[1], match[3])
			}
			if match[2] != test.token {
				t.Fatalf("rendered token=%q, want %q; summary rate=%q", match[2], test.token, match[1])
			}
			parsed, err := strconv.ParseFloat(match[1], 64)
			if err != nil {
				t.Fatalf("cannot parse rendered rate %q: %v", match[1], err)
			}
			expectedRate := float64(test.packets) / (float64(spanNS) / 1e9)
			if parsed != expectedRate {
				t.Fatalf("rendered rate=%v, want lossless observed rate %v", parsed, expectedRate)
			}
			if gotToken := mqttRateToken(parsed); gotToken != match[2] {
				t.Fatalf("rendered numeric rate implies %q but token is %q", gotToken, match[2])
			}
		})
	}
}

// TestMQTTTinyFromTCPLen verifies the tcp_len fix: truncated MQTT packets (tcp_len<10, the Malformed
// signature) now produce tiny=HIGH — which the old FrameLen-based path (full frame >=~40B) never could.
func TestMQTTTinyFromTCPLen(t *testing.T) {
	mqtt := "eth:ethertype:ip:tcp:mqtt"
	var pkts []flowPacket
	for i := 0; i < 5; i++ {
		// FrameLen 60 (full frame) but TCPLen 5 (truncated payload) — the model must see tcp_len.
		pkts = append(pkts, flowPacket{TimestampNS: int64(i) * 5_000_000, IPSrc: "10.0.0.2", IPDst: "10.0.0.1",
			Protocols: mqtt, FrameLen: 60, TCPLen: 5, TCPSrcPort: 50000, TCPDstPort: 1883, MQTTMsgType: "CONNECT", TCPFlags: "0x0018"})
	}
	got := FormatFlowWindow(pkts, 0)
	if !strings.Contains(got, "tiny=HIGH") {
		t.Errorf("tcp_len fix failed: expected tiny=HIGH from TCPLen=5, got:\n%s", got)
	}
}

// TestTinyExcludesKeepalive verifies fix B: both windows are 33% sub-10B packets, but PINGREQ
// keepalives are excluded from tiny (benign keepalive-heavy → tiny=LOW) while truncated non-keepalive
// CONNECTs still count (malformed → tiny=HIGH).
func TestTinyExcludesKeepalive(t *testing.T) {
	mqtt := "eth:ethertype:ip:tcp:mqtt"
	mk := func(n int, msg string, ln int, off int) []flowPacket {
		var out []flowPacket
		for i := 0; i < n; i++ {
			out = append(out, flowPacket{TimestampNS: int64(off+i) * 1_000_000, IPSrc: "10.0.0.2", IPDst: "10.0.0.1",
				Protocols: mqtt, FrameLen: ln, TCPLen: ln, MQTTMsgType: msg, TCPFlags: "0x0018"})
		}
		return out
	}
	// 20 normal PUBLISH + 10 tiny PINGREQ keepalives (33% <10B, all keepalive) -> tiny=LOW
	ka := append(mk(20, "PUBLISH", 120, 0), mk(10, "PINGREQ", 2, 20)...)
	if got := FormatFlowWindow(ka, 0); !strings.Contains(got, "tiny=LOW") {
		t.Errorf("keepalive-heavy window must be tiny=LOW (PINGREQ excluded), got:\n%s", got)
	}
	// 20 normal PUBLISH + 10 tiny truncated CONNECTs (33% <10B, non-keepalive) -> tiny=HIGH
	mal := append(mk(20, "PUBLISH", 120, 0), mk(10, "CONNECT", 5, 20)...)
	if got := FormatFlowWindow(mal, 0); !strings.Contains(got, "tiny=HIGH") {
		t.Errorf("truncated-CONNECT window must be tiny=HIGH, got:\n%s", got)
	}
}

// TestTCPScanRendering verifies a non-MQTT TCP scan window renders the TCP ports + flags per line
// (which the old CoAP/UDP branch dropped) and a <FLOW_SUMMARY> whose signals mark a horizontal scan:
// one source fanning SYN-only probes out to many hosts on a single port, no payload.
func TestTCPScanRendering(t *testing.T) {
	var pkts []flowPacket
	for i := 0; i < 12; i++ {
		pkts = append(pkts, flowPacket{
			TimestampNS: int64(i) * 100_000_000, IPSrc: "10.0.0.50",
			IPDst:     fmt.Sprintf("10.0.1.%d", i+1),
			Protocols: "eth:ethertype:ip:tcp", FrameLen: 54,
			TCPSrcPort: 40000 + i, TCPDstPort: 23, TCPFlags: "0x0002", // SYN
		})
	}
	got := FormatFlowWindow(pkts, 0)
	// Per-line must expose the TCP dst port (23) and the <SYN> flag.
	if !strings.Contains(got, "-> HOST_B:23.0 | Len: 54 | <SYN>") {
		t.Errorf("TCP scan line missing TCP port/flags:\n%s", got)
	}
	for _, tok := range []string{"<FLOW_SUMMARY>", "fanout=HIGH", "probe=HIGH(100% SYN)", "data=LOW", "ports=SINGLE(1)"} {
		if !strings.Contains(got, tok) {
			t.Errorf("TCP scan summary missing %q:\n%s", tok, got)
		}
	}
}

// TestTelnetBruteForceRendering verifies a Telnet brute-force window is distinguishable from a scan:
// a completed session (SYN/SYN-ACK/ACK/PSH) hammering ONE victim on port 23 with Telnet credential
// payload => fanout=LOW, data=HIGH, and the <TCP:Telnet> proto + <PSH><ACK> flags are rendered.
func TestTelnetBruteForceRendering(t *testing.T) {
	const atk, vic = "10.0.0.99", "10.0.0.20"
	pkts := []flowPacket{
		{TimestampNS: 0, IPSrc: atk, IPDst: vic, Protocols: "eth:ethertype:ip:tcp", FrameLen: 54, TCPSrcPort: 51000, TCPDstPort: 23, TCPFlags: "0x0002"},   // SYN
		{TimestampNS: 1e7, IPSrc: vic, IPDst: atk, Protocols: "eth:ethertype:ip:tcp", FrameLen: 58, TCPSrcPort: 23, TCPDstPort: 51000, TCPFlags: "0x0012"}, // SYN-ACK
	}
	// Four PSH-ACK telnet credential pushes attacker -> victim.
	for i := 0; i < 4; i++ {
		pkts = append(pkts, flowPacket{
			TimestampNS: int64(2e7) + int64(i)*1e7, IPSrc: atk, IPDst: vic,
			Protocols: "eth:ethertype:ip:tcp:telnet", FrameLen: 117,
			TCPSrcPort: 51000, TCPDstPort: 23, TCPFlags: "0x0018", // PSH-ACK
		})
	}
	got := FormatFlowWindow(pkts, 0)
	if !strings.Contains(got, "<TCP:Telnet>") || !strings.Contains(got, "| <PSH><ACK>") {
		t.Errorf("telnet line missing <TCP:Telnet>/<PSH><ACK>:\n%s", got)
	}
	for _, tok := range []string{"fanout=LOW", "data=HIGH", "ports=SINGLE", "top_port=23"} {
		if !strings.Contains(got, tok) {
			t.Errorf("telnet summary missing %q:\n%s", tok, got)
		}
	}
}
