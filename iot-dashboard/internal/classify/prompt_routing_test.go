package classify

import (
	"strings"
	"testing"
)

// TestPromptProtoFor verifies a window routes to the prompt for its dominant protocol, with the new
// non-MQTT TCP branch (scan / Telnet) selecting PromptTCP.
func TestPromptProtoFor(t *testing.T) {
	coap := func() flowPacket {
		return flowPacket{Protocols: "eth:ethertype:ip:udp:coap", UDPDstPort: 5683, CoAPCode: "0.01"}
	}
	mqtt := func() flowPacket {
		return flowPacket{Protocols: "eth:ethertype:ip:tcp:mqtt", TCPDstPort: 1883, MQTTMsgType: "CONNECT"}
	}
	tcp := func() flowPacket {
		return flowPacket{Protocols: "eth:ethertype:ip:tcp", TCPDstPort: 23, TCPFlags: "0x0002"}
	}

	cases := []struct {
		name string
		pkts []flowPacket
		want PromptProto
	}{
		{"coap", []flowPacket{coap(), coap(), coap()}, PromptCoAP},
		{"mqtt", []flowPacket{mqtt(), mqtt(), coap()}, PromptMQTT},
		{"tcp-scan", []flowPacket{tcp(), tcp(), tcp()}, PromptTCP},
		{"mqtt-beats-tcp", []flowPacket{mqtt(), mqtt(), tcp()}, PromptMQTT}, // MQTT rides TCP; precedence MQTT>TCP
		{"no-majority-defaults-coap", []flowPacket{tcp(), mqtt(), coap()}, PromptCoAP},
		{"empty-defaults-coap", nil, PromptCoAP},
	}
	for _, c := range cases {
		if got := promptProtoFor(c.pkts); got != c.want {
			t.Errorf("%s: promptProtoFor = %d, want %d", c.name, got, c.want)
		}
	}
}

// TestBuildPromptTCP verifies PromptTCP selects the TCP system prompt (with its TCP class list).
func TestBuildPromptTCP(t *testing.T) {
	msgs := BuildPrompt("<FLOW_START>\n<FLOW_END>", PromptTCP)
	if len(msgs) != 1 {
		t.Fatalf("want 1 message, got %d", len(msgs))
	}
	for _, tok := range []string{"TCP Scan", "Telnet Brute Force", "fanout=", "probe=", "data="} {
		if !strings.Contains(msgs[0].Content, tok) {
			t.Errorf("TCP prompt missing %q", tok)
		}
	}
	// Sanity: CoAP/MQTT routing still selects their own prompts.
	if c := BuildPrompt("x", PromptCoAP)[0].Content; !strings.Contains(c, "CoAP Amplification") {
		t.Errorf("CoAP prompt regressed")
	}
	if c := BuildPrompt("x", PromptMQTT)[0].Content; !strings.Contains(c, "MQTT DoS") {
		t.Errorf("MQTT prompt regressed")
	}
}

// TestNormalizeTCPLabels locks the parser fix: the new TCP labels survive normalization instead of
// being swallowed by the generic "brute"=>MQTT Brute Force / Benign-default cases.
func TestNormalizeTCPLabels(t *testing.T) {
	cases := map[string]string{
		"Telnet Brute Force": "Telnet Brute Force",
		"TCP Scan":           "TCP Scan",
		"Port Scan":          "TCP Scan",
		"MQTT Brute Force":   "MQTT Brute Force", // unchanged: no "telnet"
		"CoAP Amplification": "CoAP Amplification",
		"Benign":             "Benign",
	}
	for in, want := range cases {
		if got := normalizeLabel(in); got != want {
			t.Errorf("normalizeLabel(%q) = %q, want %q", in, got, want)
		}
	}
	// End-to-end through Parse on the reason-first JSON the model emits.
	if got := Parse(`{"Explanation":"one src SYN-sweeps many hosts","Label":"TCP Scan"}`).Label; got != "TCP Scan" {
		t.Errorf("Parse TCP Scan label = %q", got)
	}
	if got := Parse(`{"Explanation":"creds on :23","Label":"Telnet Brute Force"}`).Label; got != "Telnet Brute Force" {
		t.Errorf("Parse Telnet label = %q", got)
	}
}
