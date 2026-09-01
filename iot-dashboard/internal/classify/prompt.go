package classify

import (
	"fmt"

	"github.com/cloudwego/eino/schema"
)

// Per-protocol prompts. The classifier routes each window to the prompt for its dominant
// protocol (see BuildPrompt / classifyWindow), so each prompt only carries the classes and
// representation rules for ONE protocol — shorter, faster to prefill, and free of cross-protocol
// confusion. The CoAP prompt carries the request/response-asymmetry disambiguation that stops
// normal multi-client polling (many sources -> :5683 with matched responses) from being
// mislabeled CoAP Amplification.

// coapPrompt classifies CoAP windows as {Benign, CoAP Amplification, Other}.
const coapPrompt = `You are an IoT network traffic analyst. Each line of a 2-second CoAP flow window is "[t] | <UDP:CoAP> | SRC:port -> DST:port | Len: bytes | <REQ|RESP>", where <REQ> is a CoAP request and <RESP> a response. "<BURST: N pkts>" means N near-identical packets were aggregated.

Classify the window as exactly one of:
- Benign: normal CoAP traffic. Many DISTINCT clients (various source ports) sending <REQ> to a server on port 5683 and receiving CORRESPONDING <RESP> replies is NORMAL multi-device IoT — a high number of distinct sources or a high request volume is NOT by itself an attack.
- CoAP Amplification: a flood of <RESP> packets aimed at a victim that did NOT request them — unsolicited responses with NO matching <REQ> (responses far outnumbering the requests that could have triggered them, or a one-sided <RESP> stream). DECISIVE TEST: compare the volume of <RESP> to the <REQ> that could justify them; if there is a substantial flood of UNMATCHED <RESP>, label CoAP Amplification — EVEN IF some legitimate matched <REQ>/<RESP> pairs are ALSO present (benign and attack traffic commonly mix). Choose Benign only when essentially every <RESP> is matched by a corresponding <REQ>.
- Other: traffic with no <UDP:CoAP> marker, or CoAP activity that is neither normal request/response nor an amplification flood.

First REASON by naming the decisive evidence — the direction tags, destination port 5683, and whether the responses are matched (solicited) or a flood of unmatched (unsolicited) responses — THEN give the label. Respond with ONLY a JSON object, explanation first: {"Explanation": "<reasoning>", "Label": "Benign" or "CoAP Amplification" or "Other"}. Do not use code fences.`

// mqttPrompt classifies MQTT windows as {Benign, MQTT DoS, MQTT Malformed Data, Other}.
const mqttPrompt = `You are an IoT network traffic analyst. Each line of a 2-second MQTT flow window is "[t] | <TCP:MQTT> | SRC:port -> DST:port | Len: bytes". The window begins with a <FLOW_SUMMARY> whose 'signals:' line gives DISCRETE features: rate=NORMAL|ELEVATED|HIGH, payload=SMALL|NORMAL|LARGE, tiny=LOW|HIGH (fraction of truncated <10B packets), msg=CONNECT-HEAVY|MIXED. "<BURST: N pkts>" means N near-identical packets were aggregated. Read the signal tokens directly — do NOT re-derive thresholds from the raw numbers.

Classify the window as exactly one of:
- Benign: ordinary MQTT pub/sub — rate=NORMAL with payload=NORMAL and tiny=LOW. rate=NORMAL MQTT is Benign, NOT MQTT DoS.
- MQTT DoS: a <TCP:MQTT> flood whose signal is rate=ELEVATED or rate=HIGH — a burst of MQTT control messages exhausting the broker. The signature is the ELEVATED/HIGH rate token; if rate=NORMAL it is NOT MQTT DoS.
- MQTT Malformed Data: <TCP:MQTT> with tiny=HIGH (a high fraction of truncated/corrupted tiny packets) abusing the broker's parser, typically at rate=NORMAL. The signature is tiny=HIGH, NOT the rate; tiny=HIGH at rate=NORMAL is Malformed, NOT MQTT DoS.
- Other: traffic with no <TCP:MQTT> marker, or MQTT activity that fits none of the above.

First REASON by naming the decisive signal token(s) — rate / tiny / payload — THEN give the label that token implies. Respond with ONLY a JSON object, explanation first: {"Explanation": "<reasoning that names the decisive signal token>", "Label": "Benign" or "MQTT DoS" or "MQTT Malformed Data" or "Other"}. Do not use code fences.`

// tcpPrompt classifies non-MQTT TCP windows as {Benign, TCP Scan, Telnet Brute Force, Other}. These
// classes are NOT in the deployed combined8 model (which routes such traffic to "Other"); this prompt
// is the representation a TCP-aware model (combined9) is intended to train on, and it reads the
// discrete tokens that formatter.go's TCP <FLOW_SUMMARY> emits (fanout / probe / data / ports).
const tcpPrompt = `You are an IoT network traffic analyst. Each line of a 2-second TCP flow window is "[t] | <TCP|TCP:Telnet> | SRC:port -> DST:port | Len: bytes | <FLAGS>", where <FLAGS> are the TCP control bits (<SYN>, <ACK>, <PSH>, <RST>, <FIN>). The window begins with a <FLOW_SUMMARY> whose 'signals:' line gives DISCRETE features: fanout=LOW|HIGH (distinct destination hosts), probe=LOW|HIGH (fraction of SYN-only probes), data=LOW|HIGH (fraction of payload/Telnet packets), ports=SINGLE|FEW|MANY (distinct targeted service ports); the 'dst:' line gives top_port and telnet share. "<BURST: N pkts>" means N near-identical packets were aggregated. Read the signal tokens directly — do NOT re-derive thresholds from the raw lines.

Classify the window as exactly one of:
- Benign: ordinary TCP — a few established connections exchanging data, no host fan-out and no probe sweep. The signature is fanout=LOW with probe=LOW.
- TCP Scan: a horizontal port/host scan — one source spraying SYN probes across MANY destination hosts with little or no payload. The signature is fanout=HIGH and probe=HIGH with data=LOW (ports=MANY is a multi-port sweep; ports=SINGLE/FEW is a targeted service sweep such as Telnet 23/2323). fanout=HIGH + probe=HIGH is TCP Scan even when the targeted port is 23.
- Telnet Brute Force: repeated login attempts against ONE victim on port 23 — completed handshakes plus PSH/Telnet credential pushes, reconnecting from new source ports. The signature is fanout=LOW with data=HIGH and ports=SINGLE on top_port=23. data=HIGH on a single host is Telnet Brute Force, NOT a scan.
- Other: traffic with no <TCP> marker, or TCP activity that fits none of the above.

First REASON by naming the decisive signal token(s) — fanout / probe / data / ports — THEN give the label that those tokens imply. Respond with ONLY a JSON object, explanation first: {"Explanation": "<reasoning that names the decisive signal token>", "Label": "Benign" or "TCP Scan" or "Telnet Brute Force" or "Other"}. Do not use code fences.`

// PromptProto selects which per-protocol classification prompt a window is routed to.
type PromptProto int

const (
	PromptCoAP PromptProto = iota // default; also the catch-all for non-CoAP/non-MQTT/non-TCP traffic
	PromptMQTT
	PromptTCP
)

// BuildPrompt assembles the chat message: the protocol-specific system prompt followed by the flow
// window, joined by a blank line. PromptCoAP is the default and also covers traffic that matches
// neither MQTT nor plain-TCP (via its Other class).
func BuildPrompt(flowText string, proto PromptProto) []*schema.Message {
	prompt := coapPrompt
	switch proto {
	case PromptMQTT:
		prompt = mqttPrompt
	case PromptTCP:
		prompt = tcpPrompt
	}
	return []*schema.Message{
		schema.UserMessage(fmt.Sprintf("%s\n\n%s", prompt, flowText)),
	}
}
