// Package envelope defines the JSON structure used to wrap CoAP packet metadata
// for publication over MQTT. The schema is a strict superset of both the
// GothamDataset2025 CSV columns and the LLM flow-window fields, ensuring
// nothing is lost in the CoAP → MQTT bridge.
package envelope

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"

	"coap-mqtt-gateway/internal/coap"
)

// PacketEnvelope carries all per-packet metadata needed to reconstruct both
// the GothamDataset2025 CSV format and the LLM sliding-window flow format.
type PacketEnvelope struct {
	// Transport metadata
	TimestampNS    int64  `json:"timestamp_ns"`
	TimestampHuman string `json:"timestamp_human"`
	FrameLen       int    `json:"frame_len"`
	Protocols      string `json:"protocols"`
	EthSrc         string `json:"eth_src"`
	EthDst         string `json:"eth_dst"`
	IPSrc          string `json:"ip_src"`
	IPDst          string `json:"ip_dst"`
	IPFlags        string `json:"ip_flags"`
	IPTTL          int    `json:"ip_ttl"`
	IPProto        int    `json:"ip_proto"`
	IPChecksum     string `json:"ip_checksum"`
	UDPSrcPort     int    `json:"udp_src_port"`
	UDPDstPort     int    `json:"udp_dst_port"`

	// CoAP application layer
	CoAPType       int    `json:"coap_type"`
	CoAPTypeName   string `json:"coap_type_name"`
	CoAPCode       string `json:"coap_code"`
	CoAPMessageID  int    `json:"coap_message_id"`
	CoAPToken      string `json:"coap_token"`
	CoAPURIPath    string `json:"coap_uri_path"`
	CoAPPayload    string `json:"coap_payload"`
	CoAPPayloadLen int    `json:"coap_payload_len"`
	CoAPRawLen     int    `json:"coap_raw_len"`

	// Classification / routing
	Label    string `json:"label,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
}

// FromIncoming builds a PacketEnvelope from a received CoAP UDP packet.
// remoteAddr is the sender's address, localIP/localPort identify the gateway.
func FromIncoming(raw []byte, remoteAddr *net.UDPAddr, localIP string, localPort int, serverMAC string, receiveTime time.Time) (*PacketEnvelope, error) {
	msg, err := coap.Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("envelope: decode coap: %w", err)
	}

	env := &PacketEnvelope{
		TimestampNS:    receiveTime.UnixNano(),
		TimestampHuman: receiveTime.UTC().Format("Jan 02, 2006 15:04:05.000000000 GMT"),
		FrameLen:       coap.EthOverhead + len(raw),
		Protocols:      "eth:ethertype:ip:udp:coap",
		EthSrc:         randMAC(),
		EthDst:         serverMAC,
		IPSrc:          remoteAddr.IP.String(),
		IPDst:          localIP,
		IPProto:        17,
		IPChecksum:     randChecksum(),
		UDPSrcPort:     remoteAddr.Port,
		UDPDstPort:     localPort,

		CoAPType:       int(msg.Type),
		CoAPTypeName:   msg.TypeName(),
		CoAPCode:       msg.CodeString(),
		CoAPMessageID:  int(msg.MessageID),
		CoAPToken:      hex.EncodeToString(msg.Token),
		CoAPURIPath:    msg.URIPath(),
		CoAPPayload:    string(msg.Payload),
		CoAPPayloadLen: len(msg.Payload),
		CoAPRawLen:     len(raw),
	}

	// Heuristic TTL / IP flags assignment.
	// Attack traffic pattern: NON 2.05, both ports 5683, typically from reflectors.
	if isAttackShaped(msg, remoteAddr.Port) {
		env.IPFlags = "0x00"
		env.IPTTL = 251
		env.Label = "CoAP Amplification"
	} else {
		env.IPFlags = "0x02"
		env.IPTTL = 61
		env.Label = "Benign"
	}

	env.DeviceID = deriveSensorType(env.CoAPURIPath)

	return env, nil
}

// FromOutgoing builds a PacketEnvelope for a CoAP response sent by the gateway.
func FromOutgoing(raw []byte, remoteAddr *net.UDPAddr, localIP string, localPort int, serverMAC string, sendTime time.Time) *PacketEnvelope {
	msg, _ := coap.Decode(raw) // encoding is ours, won't fail

	env := &PacketEnvelope{
		TimestampNS:    sendTime.UnixNano(),
		TimestampHuman: sendTime.UTC().Format("Jan 02, 2006 15:04:05.000000000 GMT"),
		FrameLen:       coap.EthOverhead + len(raw),
		Protocols:      "eth:ethertype:ip:udp:coap:data-text-lines",
		EthSrc:         serverMAC,
		EthDst:         randMAC(),
		IPSrc:          localIP,
		IPDst:          remoteAddr.IP.String(),
		IPFlags:        "0x02",
		IPTTL:          64,
		IPProto:        17,
		IPChecksum:     randChecksum(),
		UDPSrcPort:     localPort,
		UDPDstPort:     remoteAddr.Port,
		Label:          "Benign",
	}

	if msg != nil {
		env.CoAPType = int(msg.Type)
		env.CoAPTypeName = msg.TypeName()
		env.CoAPCode = msg.CodeString()
		env.CoAPMessageID = int(msg.MessageID)
		env.CoAPToken = hex.EncodeToString(msg.Token)
		env.CoAPURIPath = msg.URIPath()
		env.CoAPPayload = string(msg.Payload)
		env.CoAPPayloadLen = len(msg.Payload)
		env.CoAPRawLen = len(raw)
	}

	return env
}

// ToJSON marshals the envelope to a compact JSON byte slice.
func (e *PacketEnvelope) ToJSON() ([]byte, error) {
	return json.Marshal(e)
}

// MQTTTopic returns the MQTT topic for this packet given a prefix.
// e.g. "iot/coap/traffic" + "/sensors/temperature" → "iot/coap/traffic/temperature"
func (e *PacketEnvelope) MQTTTopic(prefix string) string {
	sensor := deriveSensorType(e.CoAPURIPath)
	return prefix + "/" + sensor
}

// isAttackShaped returns true if the CoAP message looks like a reflected
// amplification response: NON type and 2.05 Content code.
//
// The source-port-5683 check is intentionally omitted: in Docker the simulator
// dials from an OS-assigned ephemeral port, so the actual UDP source port is
// never 5683 even though the packet is correctly NON 2.05 Content.
func isAttackShaped(msg *coap.Message, srcPort int) bool {
	return msg.Type == coap.TypeNON &&
		msg.Code == coap.Code205
}

// deriveSensorType extracts a short sensor type name from a CoAP URI path.
// Returns "unknown" if the path doesn't match a known sensor.
func deriveSensorType(path string) string {
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, "temp"):
		return "temperature"
	case strings.Contains(p, "hum"):
		return "humidity"
	case strings.Contains(p, "press"):
		return "pressure"
	case strings.Contains(p, "motion"):
		return "motion"
	default:
		return "unknown"
	}
}

func randMAC() string {
	return fmt.Sprintf("0c:03:36:%02x:%02x:%02x",
		rand.Intn(256), rand.Intn(256), rand.Intn(256))
}

func randChecksum() string {
	return fmt.Sprintf("0x%04x", rand.Intn(0xFFFF))
}
