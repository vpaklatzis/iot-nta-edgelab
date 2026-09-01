// Package ingest defines the packet envelope struct that mirrors the JSON
// published by coap-mqtt-gateway, and provides the MQTT subscriber and
// batch writer.
package ingest

// PacketEnvelope mirrors the JSON envelope published to MQTT by the gateway.
// Field names and json tags must exactly match coap-mqtt-gateway's envelope package.
type PacketEnvelope struct {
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
	CoAPType       int    `json:"coap_type"`
	CoAPTypeName   string `json:"coap_type_name"`
	CoAPCode       string `json:"coap_code"`
	CoAPMessageID  int    `json:"coap_message_id"`
	CoAPToken      string `json:"coap_token"`
	CoAPURIPath    string `json:"coap_uri_path"`
	CoAPPayload    string `json:"coap_payload"`
	CoAPPayloadLen int    `json:"coap_payload_len"`
	CoAPRawLen     int    `json:"coap_raw_len"`
	Label          string `json:"label"`
	DeviceID       string `json:"device_id"`
	IsDropped      bool   `json:"is_dropped"`
	// TCP / MQTT fields (zero-valued for pure CoAP/UDP packets).
	TCPSrcPort  int    `json:"tcp_src_port"`
	TCPDstPort  int    `json:"tcp_dst_port"`
	TCPFlags    string `json:"tcp_flags"`
	TCPLen      int    `json:"tcp_len"` // TCP segment length — the MQTT size feature the model trained on
	MQTTMsgType string `json:"mqtt_msg_type"`
	MQTTQoS     int    `json:"mqtt_qos"`
	MQTTKalive  int    `json:"mqtt_kalive"`
	MQTTMsgID   int    `json:"mqtt_msg_id"`
}
