// Package classify implements LLM-based traffic classification using
// the fine-tuned Nemotron model via an OpenAI-compatible API (Eino ADK).
package classify

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// flowPacket holds the fields needed to format a single packet line.
type flowPacket struct {
	TimestampNS int64
	IPSrc       string
	IPDst       string
	UDPSrcPort  int
	UDPDstPort  int
	Protocols   string
	FrameLen    int
	CoAPCode    string // e.g. "0.01" (GET, a request) | "2.05" (Content, a response) — for <REQ>/<RESP>
	// TCP / MQTT fields (zero-valued for pure CoAP/UDP packets).
	TCPSrcPort    int
	TCPDstPort    int
	TCPFlags      string
	TCPLen        int // TCP segment length — the MQTT size feature the model trained on (vs full FrameLen)
	MQTTMsgType   string
	MQTTQoS       int
	MQTTKeepalive int
	MQTTMsgID     int
}

// FormatFlowWindow converts a sorted slice of packets into the burst-aggregated
// flow text format that matches the training data exactly.
//
// The output looks like:
//
//	<FLOW_START>
//	[0.00s] | <UDP:CoAP> | 192.168.4.1:49958.0 -> 192.168.20.10:5683.0 | Len: 67
//	[0.25s] | <UDP:CoAP> | 192.168.4.1:60865.0 -> 192.168.20.10:5683.0 | Len: 62 <BURST: 3 pkts>
//	<FLOW_END>
func FormatFlowWindow(packets []flowPacket, windowStartNS int64) string {
	// Aggregate CONSECUTIVE runs of an identical signature — byte-for-byte matching the Python
	// trainer (prepare_stage2_data.format_window), which the model was trained on. (An earlier
	// global aggregation diverged from training and is fixed here for train/serve parity.)
	var lines []string
	var prevSig string
	var burstCount int
	var prevRel float64
	havePrev := false

	flush := func() {
		if havePrev {
			lines = append(lines, formatLine(prevRel, prevSig, burstCount))
		}
	}

	for _, p := range packets {
		relTime := float64(p.TimestampNS-windowStartNS) / 1e9
		proto := simplifyProtocol(p.Protocols)

		var sig string
		switch {
		case p.MQTTMsgType != "":
			// MQTT packet — format matching the training data.
			sig = formatMQTTSig(proto, p)
		case isPlainTCP(proto):
			// Non-MQTT TCP packet (TCP/port scan, Telnet brute force). Render the TCP ports (so
			// destination port 23 is visible) and the decoded TCP flags — the scan-vs-brute-force
			// discriminators the CoAP/UDP branch below silently drops (it reads UDP ports, which
			// are 0 on a TCP packet).
			sig = formatTCPLine(proto, p)
		default:
			// CoAP / other UDP packet. Append the <REQ>/<RESP> direction tag so the reflection
			// asymmetry is representable (matches Python coap_direction in prepare_stage2_data).
			srcStr := formatEndpoint(p.IPSrc, p.UDPSrcPort)
			dstStr := formatEndpoint(p.IPDst, p.UDPDstPort)
			sig = fmt.Sprintf("| <%s> | %s -> %s | Len: %d%s",
				proto, srcStr, dstStr, p.FrameLen, coapDirection(proto, p))
		}

		if havePrev && sig == prevSig {
			burstCount++
			prevRel = relTime
		} else {
			flush()
			prevSig = sig
			burstCount = 1
			prevRel = relTime
			havePrev = true
		}
	}
	flush()

	// Truncate very large windows (matching Python: first 30 + marker + last 30).
	if len(lines) > 60 {
		truncated := make([]string, 0, 61)
		truncated = append(truncated, lines[:30]...)
		truncated = append(truncated, "... <TRUNCATED_DUE_TO_SIZE> ...")
		truncated = append(truncated, lines[len(lines)-30:]...)
		lines = truncated
	}

	body := "<FLOW_START>\n" + strings.Join(lines, "\n") + "\n<FLOW_END>"
	// MQTT windows are prefixed with a <FLOW_SUMMARY> feature block (incl. the discrete 'signals:'
	// line) to match the representation the combined8 model was trained on; CoAP windows get none.
	if summary := formatMQTTSummary(packets); summary != "" {
		body = summary + body
	}
	// Non-MQTT TCP windows (TCP/port scan, Telnet brute force) get their own <FLOW_SUMMARY> whose
	// 'signals:' line carries the fan-out / SYN-probe / data / port-spread tokens that separate a
	// horizontal scan from a single-victim brute force (the per-packet lines alone cannot — both are
	// TCP/23). combined8 has no TCP class and routes these to "Other"; this representation is what a
	// future TCP-aware model (combined9) would train on, so the Python windower must mirror
	// formatTCPSummary for train/serve parity.
	if summary := formatTCPSummary(packets); summary != "" {
		body = summary + body
	}
	return anonymizeIPs(body)
}

// formatMQTTSummary builds the <FLOW_SUMMARY> feature block that the combined8
// model expects to precede MQTT windows (rate, the discrete 'signals:' tokens, message-type mix,
// payload-size distribution, QoS, keepalive, FIN teardown rate). It mirrors
// format_mqtt_window_rich() in IoT-NTA-Gemma4/src/prepare_mqtt_multiclass.py.
// Returns "" when the window has no MQTT packets, so CoAP windows are unchanged.
//
// NOTE: size features now use tcp_len (mqttLen, matching the training feature), with FrameLen as a
// fallback for legacy rows; dup_rate is always 0 (no MQTT dup flag flows through the gateway/ingest
// path). The dominant MQTT-DoS signal — high rate + CONNECT-dominated msg_types — is exact.
func formatMQTTSummary(packets []flowPacket) string {
	var mqtt []flowPacket
	for _, p := range packets {
		if p.MQTTMsgType != "" {
			mqtt = append(mqtt, p)
		}
	}
	n := len(mqtt)
	if n == 0 {
		return ""
	}

	minTS, maxTS := mqtt[0].TimestampNS, mqtt[0].TimestampNS
	for _, p := range mqtt {
		if p.TimestampNS < minTS {
			minTS = p.TimestampNS
		}
		if p.TimestampNS > maxTS {
			maxTS = p.TimestampNS
		}
	}
	span := float64(maxTS-minTS) / 1e9
	rate := float64(n) / 0.05 // cap for tiny spans, matching the Python
	if span > 0.05 {
		rate = float64(n) / span
	}

	// message-type mix, ordered by count desc (then first-seen), like Counter.most_common
	mtCount := map[string]int{}
	var mtOrder []string
	for _, p := range mqtt {
		if _, ok := mtCount[p.MQTTMsgType]; !ok {
			mtOrder = append(mtOrder, p.MQTTMsgType)
		}
		mtCount[p.MQTTMsgType]++
	}
	sort.SliceStable(mtOrder, func(i, j int) bool { return mtCount[mtOrder[i]] > mtCount[mtOrder[j]] })
	mtParts := make([]string, 0, len(mtOrder))
	for _, k := range mtOrder {
		mtParts = append(mtParts, fmt.Sprintf("%s=%d(%d%%)", k, mtCount[k], pct(mtCount[k], n)))
	}

	// payload-size distribution (tcp_len — the training feature; FrameLen fallback for legacy rows)
	lmin, lmax, lsum, tiny, large := mqttLen(mqtt[0]), mqttLen(mqtt[0]), 0, 0, 0
	for _, p := range mqtt {
		l := mqttLen(p)
		if l < lmin {
			lmin = l
		}
		if l > lmax {
			lmax = l
		}
		lsum += l
		// tiny = truncated NON-KEEPALIVE small packets (the Malformed signature). PINGREQ/PINGRESP are
		// legitimately ~2B but benign, so excluding them stops keepalive-heavy benign MQTT from tripping
		// tiny=HIGH. Mirrors prepare_mqtt_multiclass; no-op on the training distribution (no keepalive
		// was <10B there), so it needs no retrain — it just makes the served feature robust.
		if l < 10 && p.MQTTMsgType != "PINGREQ" && p.MQTTMsgType != "PINGRESP" {
			tiny++
		}
		if l > 500 {
			large++
		}
	}
	lmean := int(math.Round(float64(lsum) / float64(n)))

	// QoS distribution, sorted by key
	qosCount := map[int]int{}
	for _, p := range mqtt {
		qosCount[p.MQTTQoS]++
	}
	qosKeys := make([]int, 0, len(qosCount))
	for k := range qosCount {
		qosKeys = append(qosKeys, k)
	}
	sort.Ints(qosKeys)
	qosParts := make([]string, 0, len(qosKeys))
	for _, k := range qosKeys {
		qosParts = append(qosParts, fmt.Sprintf("%d:%d", k, qosCount[k]))
	}

	// distinct nonzero keepalive values, sorted (Python prints the list, e.g. [60])
	kaSet := map[int]bool{}
	for _, p := range mqtt {
		if p.MQTTKeepalive != 0 {
			kaSet[p.MQTTKeepalive] = true
		}
	}
	kaVals := make([]int, 0, len(kaSet))
	for k := range kaSet {
		kaVals = append(kaVals, k)
	}
	sort.Ints(kaVals)
	kaStr := "none"
	if len(kaVals) > 0 {
		parts := make([]string, len(kaVals))
		for i, v := range kaVals {
			parts[i] = fmt.Sprintf("%d", v)
		}
		kaStr = "[" + strings.Join(parts, ", ") + "]"
	}

	// FIN teardown rate from TCP flags; dup_rate is unavailable -> 0
	fin := 0
	for _, p := range mqtt {
		if tcpFlagsValue(p.TCPFlags)&0x01 != 0 {
			fin++
		}
	}

	// Discrete tree-derived SIGNAL tokens (must match prepare_mqtt_multiclass.format_mqtt_window_rich):
	// rate cut 53/150, payload(mean_len) cut 90/500, tiny>=7%, connect>60%.
	// NOTE: tiny/payload here use FrameLen as the tcp_len proxy (the gateway carries no tcp_len), so
	// tiny=HIGH (the MQTT-Malformed signal) cannot fire live until tcp_len is captured at the gateway.
	rateTok := mqttRateToken(rate)
	// The token above is derived from the full-precision observed rate. Preserve
	// that same value in the rendered representation: rounding it to an integer
	// can cross a cut point (for example, 149.75 -> 150) and make an ELEVATED
	// token contradict the numeric field consumed by the parity extractor.
	rateText := formatMQTTRate(rate)
	payTok := "NORMAL"
	if lmean < 90 {
		payTok = "SMALL"
	} else if lmean >= 500 {
		payTok = "LARGE"
	}
	tinyPct := pct(tiny, n)
	tinyTok := "LOW"
	if tinyPct >= 7 {
		tinyTok = "HIGH"
	}
	connTok := "MIXED"
	if float64(mtCount["CONNECT"])/float64(n) > 0.6 {
		connTok = "CONNECT-HEAVY"
	}

	return fmt.Sprintf(
		"<FLOW_SUMMARY>\n"+
			"duration=%.2fs | packets=%d | rate=%s pkts/s\n"+
			"signals: rate=%s(%s/s) | payload=%s(mean %dB) | tiny=%s(%d%%) | msg=%s\n"+
			"msg_types: %s\n"+
			"tcp_len: min=%d mean=%d max=%d | tiny(<10)=%d%% large(>500)=%d%%\n"+
			"qos: {%s} | keepalive=%s | FIN_rate=%d%% | dup_rate=0%%\n"+
			"<FLOW_SUMMARY_END>\n",
		span, n, rateText,
		rateTok, rateText, payTok, lmean, tinyTok, tinyPct, connTok,
		strings.Join(mtParts, ", "),
		lmin, lmean, lmax, pct(tiny, n), pct(large, n),
		strings.Join(qosParts, ", "), kaStr, pct(fin, n),
	)
}

// mqttRateToken applies the deployed MQTT rate cuts to the observed rate.
// Keep this decision on the unrounded value so the 53/150 thresholds remain
// exactly aligned with the Python training and inference representation.
func mqttRateToken(rate float64) string {
	if rate >= 150 {
		return "HIGH"
	}
	if rate >= 53 {
		return "ELEVATED"
	}
	return "NORMAL"
}

// formatMQTTRate returns a lossless, non-exponent decimal representation. A
// Python float parsed from this text therefore lands on the same side of every
// threshold as the value used by mqttRateToken.
func formatMQTTRate(rate float64) string {
	return strconv.FormatFloat(rate, 'f', -1, 64)
}

// pct returns round(100*x/n) as an integer percentage.
func pct(x, n int) int {
	return int(math.Round(100 * float64(x) / float64(n)))
}

// TCP (non-MQTT) flow-summary thresholds. They bucket a window's TCP shape into the discrete tokens a
// TCP-aware classifier reads directly (mirroring the MQTT 'signals:' design). Tuned to the Gotham
// combined-cycle captures: a horizontal scan fans out to many destination hosts with SYN-only probes
// and no payload, while a Telnet brute force hammers ONE victim with completed sessions and
// PSH/Telnet credential data.
const (
	tcpFanoutHighHosts = 4     // >= this many distinct dst IPs in a window => fanout=HIGH (scan-like)
	tcpProbeHighPct    = 40    // >= this % SYN-only (probe, no ACK) => probe=HIGH (scan-like)
	tcpDataHighPct     = 20    // >= this % PSH/Telnet-bearing => data=HIGH (brute-force session)
	tcpPortsManyMax    = 5     // > this many distinct TARGETED dst ports => ports=MANY (masscan-style sweep)
	tcpEphemeralPort   = 32768 // dst ports >= this are reply-leg client ports (Linux ephemeral range), not targeted services
)

// isPlainTCP reports whether a simplified protocol string is a non-MQTT TCP packet (e.g. "TCP" or
// "TCP:Telnet"). MQTT rides TCP too but is handled by its own (MQTTMsgType) branch, so it is excluded.
func isPlainTCP(proto string) bool {
	return strings.HasPrefix(proto, "TCP") && !strings.Contains(proto, "MQTT")
}

// formatTCPLine builds the per-packet line for a non-MQTT TCP packet, exposing the TCP ports (so the
// destination port — 23 for Telnet — is visible) and the decoded TCP flags (SYN/RST/PSH/ACK/FIN).
func formatTCPLine(proto string, p flowPacket) string {
	src := formatEndpoint(p.IPSrc, p.TCPSrcPort)
	dst := formatEndpoint(p.IPDst, p.TCPDstPort)
	sig := fmt.Sprintf("| <%s> | %s -> %s | Len: %d", proto, src, dst, p.FrameLen)
	if flags := formatTCPFlags(p.TCPFlags); flags != "" {
		sig += " | " + flags
	}
	return sig
}

// formatTCPSummary builds a <FLOW_SUMMARY> block for non-MQTT TCP windows; returns "" when the window
// has no plain-TCP packets (so CoAP/MQTT windows are unaffected). The 'signals:' line is the
// load-bearing feature: fanout (distinct dst hosts) + probe (SYN-only %) + data (PSH/Telnet %) + ports
// (distinct dst ports) jointly separate a scan from a brute force, which the per-packet lines alone
// cannot (both are TCP to port 23). A future TCP-aware model must be trained on this exact shape.
func formatTCPSummary(packets []flowPacket) string {
	var tcp []flowPacket
	for _, p := range packets {
		if p.MQTTMsgType == "" && isPlainTCP(simplifyProtocol(p.Protocols)) {
			tcp = append(tcp, p)
		}
	}
	n := len(tcp)
	if n == 0 {
		return ""
	}

	minTS, maxTS := tcp[0].TimestampNS, tcp[0].TimestampNS
	dstHosts := map[string]bool{}
	dstPorts := map[int]bool{}
	portCount := map[int]int{}
	var synOnly, synAck, ack, psh, rst, fin, telnet int
	for _, p := range tcp {
		if p.TimestampNS < minTS {
			minTS = p.TimestampNS
		}
		if p.TimestampNS > maxTS {
			maxTS = p.TimestampNS
		}
		if p.IPDst != "" {
			dstHosts[p.IPDst] = true
		}
		// Count only TARGETED service ports — a bidirectional capture's reply leg carries the
		// attacker's ephemeral client port as its dst, which would otherwise inflate the port spread
		// and make a single-victim brute force look like a multi-port sweep.
		if p.TCPDstPort > 0 && p.TCPDstPort < tcpEphemeralPort {
			dstPorts[p.TCPDstPort] = true
			portCount[p.TCPDstPort]++
		}
		f := tcpFlagsValue(p.TCPFlags)
		isSyn := f&0x02 != 0
		isAck := f&0x10 != 0
		switch {
		case isSyn && isAck:
			synAck++
		case isSyn:
			synOnly++
		}
		if isAck {
			ack++
		}
		if f&0x08 != 0 {
			psh++
		}
		if f&0x04 != 0 {
			rst++
		}
		if f&0x01 != 0 {
			fin++
		}
		if strings.Contains(simplifyProtocol(p.Protocols), "Telnet") {
			telnet++
		}
	}

	span := float64(maxTS-minTS) / 1e9
	rate := float64(n) / 0.05 // cap for tiny spans, matching the MQTT summary
	if span > 0.05 {
		rate = float64(n) / span
	}

	// data = credential/payload-bearing fraction: PSH packets or Telnet-layer packets (whichever is
	// larger), so a brute force registers data=HIGH whether the capture decoded the telnet layer or not.
	dataCount := psh
	if telnet > dataCount {
		dataCount = telnet
	}

	fanoutTok := "LOW"
	if len(dstHosts) >= tcpFanoutHighHosts {
		fanoutTok = "HIGH"
	}
	probeTok := "LOW"
	if pct(synOnly, n) >= tcpProbeHighPct {
		probeTok = "HIGH"
	}
	dataTok := "LOW"
	if pct(dataCount, n) >= tcpDataHighPct {
		dataTok = "HIGH"
	}
	portsTok := "SINGLE"
	switch {
	case len(dstPorts) > tcpPortsManyMax:
		portsTok = "MANY"
	case len(dstPorts) > 1:
		portsTok = "FEW"
	}

	// top (most-targeted) destination port, deterministic on ties via sorted iteration.
	ports := make([]int, 0, len(portCount))
	for k := range portCount {
		ports = append(ports, k)
	}
	sort.Ints(ports)
	topPort, topN := 0, -1
	for _, k := range ports {
		if portCount[k] > topN {
			topN = portCount[k]
			topPort = k
		}
	}
	if topN < 0 { // window had only ephemeral reply-leg dst ports
		topN = 0
	}

	return fmt.Sprintf(
		"<FLOW_SUMMARY>\n"+
			"duration=%.2fs | packets=%d | rate=%.0f pkts/s\n"+
			"signals: fanout=%s(%d dst) | probe=%s(%d%% SYN) | data=%s(%d%%) | ports=%s(%d)\n"+
			"flags: SYN=%d%% SYN-ACK=%d%% ACK=%d%% PSH=%d%% RST=%d%% FIN=%d%%\n"+
			"dst: top_port=%d(%d%%) distinct_ports=%d distinct_hosts=%d telnet=%d%%\n"+
			"<FLOW_SUMMARY_END>\n",
		span, n, rate,
		fanoutTok, len(dstHosts), probeTok, pct(synOnly, n), dataTok, pct(dataCount, n), portsTok, len(dstPorts),
		pct(synOnly+synAck, n), pct(synAck, n), pct(ack, n), pct(psh, n), pct(rst, n), pct(fin, n),
		topPort, pct(topN, n), len(dstPorts), len(dstHosts), pct(telnet, n),
	)
}

// mqttLen returns the TCP segment length used for MQTT size features (tiny/payload/Len), matching
// the training feature (MQTTEEB-D tcp_len). Falls back to FrameLen for legacy rows that predate
// tcp_len capture. (CoAP keeps FrameLen, which matches its training feature frame.len.)
func mqttLen(p flowPacket) int {
	if p.TCPLen > 0 {
		return p.TCPLen
	}
	return p.FrameLen
}

func formatLine(relTime float64, sig string, burstCount int) string {
	if burstCount > 1 {
		return fmt.Sprintf("[%.2fs] %s <BURST: %d pkts>", relTime, sig, burstCount)
	}
	return fmt.Sprintf("[%.2fs] %s", relTime, sig)
}

// formatMQTTSig builds the signature string for an MQTT packet, matching
// the format produced by prepare_mqtt_data.py.
func formatMQTTSig(proto string, p flowPacket) string {
	parts := []string{fmt.Sprintf("| <%s> | %s", proto, p.MQTTMsgType)}
	if p.MQTTMsgType == "PUBLISH" && p.MQTTQoS > 0 {
		parts = append(parts, fmt.Sprintf("QoS=%d", p.MQTTQoS))
	}
	parts = append(parts, fmt.Sprintf("| Len: %d", mqttLen(p)))
	if flags := formatTCPFlags(p.TCPFlags); flags != "" {
		parts = append(parts, fmt.Sprintf("| %s", flags))
	}
	if p.MQTTMsgType == "CONNECT" && p.MQTTKeepalive > 0 {
		parts = append(parts, fmt.Sprintf("| keepalive=%d", p.MQTTKeepalive))
	}
	if p.MQTTMsgType == "PUBLISH" && p.MQTTMsgID > 0 {
		parts = append(parts, fmt.Sprintf("| msg_id=%d", p.MQTTMsgID))
	}
	return strings.Join(parts, " ")
}

// formatTCPFlags converts a hex TCP flags string (e.g. "0x0018") to readable
// tokens matching the training data format.
func formatTCPFlags(flagsHex string) string {
	val := tcpFlagsValue(flagsHex)
	if val == 0 {
		return ""
	}
	var parts []string
	if val&0x02 != 0 {
		parts = append(parts, "<SYN>")
	}
	if val&0x01 != 0 {
		parts = append(parts, "<FIN>")
	}
	if val&0x04 != 0 {
		parts = append(parts, "<RST>")
	}
	if val&0x08 != 0 {
		parts = append(parts, "<PSH>")
	}
	if val&0x10 != 0 {
		parts = append(parts, "<ACK>")
	}
	return strings.Join(parts, "")
}

// tcpFlagsValue parses a TCP flags string (hex "0x0018" or decimal) to its int value.
func tcpFlagsValue(flagsHex string) int64 {
	if flagsHex == "" {
		return 0
	}
	var val int64
	if strings.HasPrefix(flagsHex, "0x") || strings.HasPrefix(flagsHex, "0X") {
		fmt.Sscanf(flagsHex, "%v", &val)
	} else {
		fmt.Sscanf(flagsHex, "%d", &val)
	}
	return val
}

// coapDirection returns " | <REQ>" or " | <RESP>" for CoAP packets ("" otherwise), matching
// prepare_stage2_data.coap_direction: prefer coap.code (0.xx = request method, 2/4/5.xx = response);
// fall back to port (src 5683 => response, dst 5683 => request) when coap.code is absent.
func coapDirection(proto string, p flowPacket) string {
	if !strings.Contains(proto, "CoAP") {
		return ""
	}
	code := strings.TrimSpace(p.CoAPCode)
	if code != "" {
		if strings.HasPrefix(code, "0.") {
			return " | <REQ>"
		}
		return " | <RESP>"
	}
	if p.UDPSrcPort == 5683 {
		return " | <RESP>"
	}
	if p.UDPDstPort == 5683 {
		return " | <REQ>"
	}
	return ""
}

// formatEndpoint produces "ip:port.0" when port > 0, or just "ip" otherwise.
// The ".0" suffix matches the training data (CSV had float-typed port columns).
func formatEndpoint(ip string, port int) string {
	if port > 0 {
		return fmt.Sprintf("%s:%d.0", ip, port)
	}
	return ip
}

var ipRe = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)

// anonymizeIPs replaces each unique IP with HOST_A, HOST_B, ... in order of
// first appearance. Must produce identical output to the Python anonymize_ips()
// in prepare_stage2_data.py.
func anonymizeIPs(flowText string) string {
	seen := make(map[string]string)
	labelIdx := 0
	return ipRe.ReplaceAllStringFunc(flowText, func(ip string) string {
		if label, ok := seen[ip]; ok {
			return label
		}
		label := fmt.Sprintf("HOST_%c", 'A'+labelIdx)
		seen[ip] = label
		labelIdx++
		return label
	})
}

// simplifyProtocol maps the colon-separated protocol string from the gateway
// (e.g. "eth:ethertype:ip:udp:coap") to the compact form used in training
// (e.g. "UDP:CoAP").
func simplifyProtocol(protocols string) string {
	tokens := strings.Split(strings.ToLower(protocols), ":")
	tokenSet := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		tokenSet[t] = true
	}

	var mapped []string

	// Transport layer
	switch {
	case tokenSet["udp"]:
		mapped = append(mapped, "UDP")
	case tokenSet["tcp"]:
		mapped = append(mapped, "TCP")
	case tokenSet["icmp"]:
		mapped = append(mapped, "ICMP")
	}

	// Application layer
	switch {
	case tokenSet["coap"]:
		mapped = append(mapped, "CoAP")
	case tokenSet["mqtt"]:
		mapped = append(mapped, "MQTT")
	case tokenSet["telnet"]:
		mapped = append(mapped, "Telnet")
	case tokenSet["tftp"]:
		mapped = append(mapped, "TFTP")
	case tokenSet["http"]:
		mapped = append(mapped, "HTTP")
	case tokenSet["snmp"]:
		mapped = append(mapped, "SNMP")
	}

	if len(mapped) == 0 {
		if tokenSet["arp"] {
			return "ARP"
		}
		return "UNKNOWN"
	}
	return strings.Join(mapped, ":")
}
