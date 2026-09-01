"""Per-protocol prompts + label parser + protocol routing for IoT-NTA-Edge.

COAP_PROMPT / MQTT_PROMPT / TCP_PROMPT MUST stay byte-identical to coapPrompt / mqttPrompt / tcpPrompt
in iot-dashboard/internal/classify/prompt.go — the deployed runtime contract. Training examples are
assembled as `build_prompt(flow_text, proto)` == `<protocol prompt> + "\n\n" + <flow window>`,
reproducing the dashboard's BuildPrompt exactly (train/serve parity).
"""
import re

COAP_CLASSES = ["Benign", "CoAP Amplification", "Other"]
MQTT_CLASSES = ["Benign", "MQTT DoS", "MQTT Malformed Data", "Other"]
TCP_CLASSES = ["Benign", "TCP Scan", "Telnet Brute Force", "Other"]

COAP_PROMPT = '''You are an IoT network traffic analyst. Each line of a 2-second CoAP flow window is "[t] | <UDP:CoAP> | SRC:port -> DST:port | Len: bytes | <REQ|RESP>", where <REQ> is a CoAP request and <RESP> a response. "<BURST: N pkts>" means N near-identical packets were aggregated.

Classify the window as exactly one of:
- Benign: normal CoAP traffic. Many DISTINCT clients (various source ports) sending <REQ> to a server on port 5683 and receiving CORRESPONDING <RESP> replies is NORMAL multi-device IoT — a high number of distinct sources or a high request volume is NOT by itself an attack.
- CoAP Amplification: a flood of <RESP> packets aimed at a victim that did NOT request them — unsolicited responses with NO matching <REQ> (responses far outnumbering the requests that could have triggered them, or a one-sided <RESP> stream). DECISIVE TEST: compare the volume of <RESP> to the <REQ> that could justify them; if there is a substantial flood of UNMATCHED <RESP>, label CoAP Amplification — EVEN IF some legitimate matched <REQ>/<RESP> pairs are ALSO present (benign and attack traffic commonly mix). Choose Benign only when essentially every <RESP> is matched by a corresponding <REQ>.
- Other: traffic with no <UDP:CoAP> marker, or CoAP activity that is neither normal request/response nor an amplification flood.

First REASON by naming the decisive evidence — the direction tags, destination port 5683, and whether the responses are matched (solicited) or a flood of unmatched (unsolicited) responses — THEN give the label. Respond with ONLY a JSON object, explanation first: {"Explanation": "<reasoning>", "Label": "Benign" or "CoAP Amplification" or "Other"}. Do not use code fences.'''

MQTT_PROMPT = '''You are an IoT network traffic analyst. Each line of a 2-second MQTT flow window is "[t] | <TCP:MQTT> | SRC:port -> DST:port | Len: bytes". The window begins with a <FLOW_SUMMARY> whose 'signals:' line gives DISCRETE features: rate=NORMAL|ELEVATED|HIGH, payload=SMALL|NORMAL|LARGE, tiny=LOW|HIGH (fraction of truncated <10B packets), msg=CONNECT-HEAVY|MIXED. "<BURST: N pkts>" means N near-identical packets were aggregated. Read the signal tokens directly — do NOT re-derive thresholds from the raw numbers.

Classify the window as exactly one of:
- Benign: ordinary MQTT pub/sub — rate=NORMAL with payload=NORMAL and tiny=LOW. rate=NORMAL MQTT is Benign, NOT MQTT DoS.
- MQTT DoS: a <TCP:MQTT> flood whose signal is rate=ELEVATED or rate=HIGH — a burst of MQTT control messages exhausting the broker. The signature is the ELEVATED/HIGH rate token; if rate=NORMAL it is NOT MQTT DoS.
- MQTT Malformed Data: <TCP:MQTT> with tiny=HIGH (a high fraction of truncated/corrupted tiny packets) abusing the broker's parser, typically at rate=NORMAL. The signature is tiny=HIGH, NOT the rate; tiny=HIGH at rate=NORMAL is Malformed, NOT MQTT DoS.
- Other: traffic with no <TCP:MQTT> marker, or MQTT activity that fits none of the above.

First REASON by naming the decisive signal token(s) — rate / tiny / payload — THEN give the label that token implies. Respond with ONLY a JSON object, explanation first: {"Explanation": "<reasoning that names the decisive signal token>", "Label": "Benign" or "MQTT DoS" or "MQTT Malformed Data" or "Other"}. Do not use code fences.'''

TCP_PROMPT = '''You are an IoT network traffic analyst. Each line of a 2-second TCP flow window is "[t] | <TCP|TCP:Telnet> | SRC:port -> DST:port | Len: bytes | <FLAGS>", where <FLAGS> are the TCP control bits (<SYN>, <ACK>, <PSH>, <RST>, <FIN>). The window begins with a <FLOW_SUMMARY> whose 'signals:' line gives DISCRETE features: fanout=LOW|HIGH (distinct destination hosts), probe=LOW|HIGH (fraction of SYN-only probes), data=LOW|HIGH (fraction of payload/Telnet packets), ports=SINGLE|FEW|MANY (distinct targeted service ports); the 'dst:' line gives top_port and telnet share. "<BURST: N pkts>" means N near-identical packets were aggregated. Read the signal tokens directly — do NOT re-derive thresholds from the raw lines.

Classify the window as exactly one of:
- Benign: ordinary TCP — a few established connections exchanging data, no host fan-out and no probe sweep. The signature is fanout=LOW with probe=LOW.
- TCP Scan: a horizontal port/host scan — one source spraying SYN probes across MANY destination hosts with little or no payload. The signature is fanout=HIGH and probe=HIGH with data=LOW (ports=MANY is a multi-port sweep; ports=SINGLE/FEW is a targeted service sweep such as Telnet 23/2323). fanout=HIGH + probe=HIGH is TCP Scan even when the targeted port is 23.
- Telnet Brute Force: repeated login attempts against ONE victim on port 23 — completed handshakes plus PSH/Telnet credential pushes, reconnecting from new source ports. The signature is fanout=LOW with data=HIGH and ports=SINGLE on top_port=23. data=HIGH on a single host is Telnet Brute Force, NOT a scan.
- Other: traffic with no <TCP> marker, or TCP activity that fits none of the above.

First REASON by naming the decisive signal token(s) — fanout / probe / data / ports — THEN give the label that those tokens imply. Respond with ONLY a JSON object, explanation first: {"Explanation": "<reasoning that names the decisive signal token>", "Label": "Benign" or "TCP Scan" or "Telnet Brute Force" or "Other"}. Do not use code fences.'''

_PROMPT_BY_PROTO = {"coap": COAP_PROMPT, "mqtt": MQTT_PROMPT, "tcp": TCP_PROMPT}


def build_prompt(flow_text: str, proto: str) -> str:
    """Assemble exactly as the dashboard's BuildPrompt: <prompt> + blank line + window.
    proto is 'coap' | 'mqtt' | 'tcp' (anything else falls back to the CoAP prompt, matching
    BuildPrompt's PromptCoAP default)."""
    prompt = _PROMPT_BY_PROTO.get(proto, COAP_PROMPT)
    return f"{prompt}\n\n{flow_text}"


def route_proto(flow_text: str) -> str:
    """Eval-time 3-way protocol routing, mirroring classifier.go promptProtoFor's precedence
    MQTT > TCP > CoAP. MQTT windows carry the per-packet <TCP:MQTT> marker; non-MQTT TCP windows
    (port scan / telnet brute force) carry <TCP>/<TCP:Telnet> lines plus a fanout=/probe= summary;
    CoAP windows have <UDP:CoAP>. Default CoAP (its Other class is the catch-all)."""
    if "<TCP:MQTT>" in flow_text:
        return "mqtt"
    if "<TCP>" in flow_text or "<TCP:Telnet>" in flow_text or "fanout=" in flow_text:
        return "tcp"
    return "coap"


def route_is_mqtt(flow_text: str) -> bool:
    """Back-compat 2-way helper (MQTT vs not). Prefer route_proto for 3-way routing."""
    return "<TCP:MQTT>" in flow_text


def parse_label(raw: str, protocol: str) -> str:
    """Extract the Label from the model's JSON output, map to the protocol's class set.
    Defaults to 'Other' (the deployed prompts make 'no marker / unrecognized' => Other, NOT Benign)."""
    classes = {"mqtt": MQTT_CLASSES, "tcp": TCP_CLASSES}.get(protocol, COAP_CLASSES)
    cand = raw or ""
    m = re.search(r'"Label"\s*:\s*"([^"]+)"', cand)
    if m:
        cand = m.group(1)
    low = cand.lower()
    for c in classes:               # exact class-name match first
        if c.lower() in low:
            return c
    if protocol == "mqtt":          # fuzzy fallbacks
        if "malform" in low or "truncat" in low or "corrupt" in low:
            return "MQTT Malformed Data"
        if "denial" in low or "dos" in low or "flood" in low:
            return "MQTT DoS"
        if "benign" in low or "normal" in low or "legitimate" in low:
            return "Benign"
    elif protocol == "tcp":         # telnet before scan (Telnet wins on a single victim:23)
        if "telnet" in low or "brute" in low:
            return "Telnet Brute Force"
        if "scan" in low or "probe" in low or "sweep" in low:
            return "TCP Scan"
        if "benign" in low or "normal" in low or "legitimate" in low:
            return "Benign"
    else:
        if "amplif" in low or "reflect" in low or "unsolicit" in low:
            return "CoAP Amplification"
        if "benign" in low or "normal" in low or "legitimate" in low:
            return "Benign"
    return "Other"
