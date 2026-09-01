package classify

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// CaptureResult is the offline-reconstruction of a single 2 s window: the exact model-input text the
// live classifier would have produced (via FormatFlowWindow), plus the per-packet ground-truth label
// counts (simulator/gateway intent) for deriving the window's ground-truth class.
type CaptureResult struct {
	Text        string
	PacketCount int
	LabelCounts map[string]int
}

// CaptureWindow reconstructs a window's model input + ground-truth label counts from coap_packets,
// reusing the identical fetch query + FormatFlowWindow as the live classification path. Used by the
// cmd/capture tool to freeze a labeled window set for offline multi-model evaluation.
func CaptureWindow(ctx context.Context, pool *pgxpool.Pool, startNS, endNS int64) (*CaptureResult, error) {
	rows, err := pool.Query(ctx, `
		SELECT timestamp_ns, ip_src, ip_dst, udp_src_port, udp_dst_port,
		       protocols, frame_len, coap_code,
		       tcp_src_port, tcp_dst_port, tcp_flags, tcp_len,
		       mqtt_msg_type, mqtt_qos, mqtt_kalive, mqtt_msg_id, label
		FROM coap_packets
		WHERE timestamp_ns >= $1 AND timestamp_ns < $2
		  AND is_dropped = false
		ORDER BY timestamp_ns`, startNS, endNS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var packets []flowPacket
	counts := make(map[string]int)
	for rows.Next() {
		var p flowPacket
		var ipSrc, ipDst, protocols, tcpFlags, mqttMsgType, coapCode, label *string
		var udpSrc, udpDst, frameLen, tcpSrc, tcpDst, tcpLen, mqttQoS, mqttKalive, mqttMsgID *int
		if err := rows.Scan(
			&p.TimestampNS, &ipSrc, &ipDst, &udpSrc, &udpDst,
			&protocols, &frameLen, &coapCode,
			&tcpSrc, &tcpDst, &tcpFlags, &tcpLen,
			&mqttMsgType, &mqttQoS, &mqttKalive, &mqttMsgID, &label,
		); err != nil {
			return nil, err
		}
		if ipSrc != nil {
			p.IPSrc = *ipSrc
		}
		if ipDst != nil {
			p.IPDst = *ipDst
		}
		if udpSrc != nil {
			p.UDPSrcPort = *udpSrc
		}
		if udpDst != nil {
			p.UDPDstPort = *udpDst
		}
		if protocols != nil {
			p.Protocols = *protocols
		}
		if frameLen != nil {
			p.FrameLen = *frameLen
		}
		if coapCode != nil {
			p.CoAPCode = *coapCode
		}
		if tcpSrc != nil {
			p.TCPSrcPort = *tcpSrc
		}
		if tcpDst != nil {
			p.TCPDstPort = *tcpDst
		}
		if tcpFlags != nil {
			p.TCPFlags = *tcpFlags
		}
		if tcpLen != nil {
			p.TCPLen = *tcpLen
		}
		if mqttMsgType != nil {
			p.MQTTMsgType = *mqttMsgType
		}
		if mqttQoS != nil {
			p.MQTTQoS = *mqttQoS
		}
		if mqttKalive != nil {
			p.MQTTKeepalive = *mqttKalive
		}
		if mqttMsgID != nil {
			p.MQTTMsgID = *mqttMsgID
		}
		lbl := ""
		if label != nil {
			lbl = *label
		}
		counts[lbl]++
		packets = append(packets, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &CaptureResult{
		Text:        FormatFlowWindow(packets, startNS),
		PacketCount: len(packets),
		LabelCounts: counts,
	}, nil
}
