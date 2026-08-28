package attack

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestBuildTCPEnvelopeSchema verifies the synthetic TCP envelope mirrors the dashboard ingest schema:
// TCP fields populated, MQTT/CoAP/UDP fields left zero so the dashboard formatter routes it to the
// non-MQTT TCP branch.
func TestBuildTCPEnvelopeSchema(t *testing.T) {
	// SYN scan probe.
	syn := buildTCPEnvelope("192.168.35.10", "192.168.20.7", 41000, 23, "0x0002", 54, 0, false, "TCP Scan", "tcp-scan")
	if syn.Protocols != "eth:ethertype:ip:tcp" || syn.IPProto != 6 {
		t.Errorf("scan probe wrong protocol stack: %q proto=%d", syn.Protocols, syn.IPProto)
	}
	if syn.TCPDstPort != 23 || syn.TCPFlags != "0x0002" || syn.Label != "TCP Scan" {
		t.Errorf("scan probe wrong TCP fields: dst=%d flags=%q label=%q", syn.TCPDstPort, syn.TCPFlags, syn.Label)
	}
	if syn.MQTTMsgType != "" || syn.CoAPCode != "" || syn.UDPDstPort != 0 {
		t.Errorf("scan probe leaked MQTT/CoAP/UDP fields: %+v", syn)
	}

	// Telnet credential push carries the telnet layer and a non-zero TCP segment length.
	psh := buildTCPEnvelope("192.168.0.100", "192.168.20.19", 41000, 23, "0x0018", 90, 36, true, "Telnet Brute Force", "telnet-bf")
	if !strings.Contains(psh.Protocols, ":telnet") {
		t.Errorf("telnet push missing telnet layer: %q", psh.Protocols)
	}
	if psh.TCPLen != 36 || psh.TCPFlags != "0x0018" {
		t.Errorf("telnet push wrong TCP fields: len=%d flags=%q", psh.TCPLen, psh.TCPFlags)
	}

	// Round-trips through JSON with the snake_case keys the dashboard ingest expects.
	b, err := json.Marshal(syn)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{`"protocols":"eth:ethertype:ip:tcp"`, `"ip_proto":6`, `"tcp_dst_port":23`, `"tcp_flags":"0x0002"`, `"label":"TCP Scan"`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("envelope JSON missing %s:\n%s", key, b)
		}
	}
}

// TestParsePorts covers the scan port-list parsing and its fallback.
func TestParsePorts(t *testing.T) {
	if got := parsePorts("23, 2323 ,80"); len(got) != 3 || got[0] != 23 || got[2] != 80 {
		t.Errorf("parsePorts list = %v", got)
	}
	if got := parsePorts("  "); len(got) != 2 || got[0] != 23 || got[1] != 2323 {
		t.Errorf("parsePorts fallback = %v", got)
	}
}
