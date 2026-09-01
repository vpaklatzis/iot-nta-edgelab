# CoAP-MQTT Gateway

A Go server that bridges CoAP (RFC 7252) UDP traffic to MQTT. It receives CoAP packets from IoT devices (or the `coap-iot-simulator`), wraps each packet's full metadata in a JSON envelope, and publishes it to an MQTT broker. The gateway also responds to CoAP GET requests with simulated sensor data, acting as a functional IoT endpoint.

In addition to forwarding traffic, the gateway participates in a **real-time filtering control loop**: it subscribes to an MQTT control topic where the `iot-dashboard` publishes mitigation commands, and applies in-memory filtering rules (block, rate-limit, resource restriction) to incoming CoAP packets without restarting.

## Architecture

```
coap-iot-simulator (sensors / attack)
        |  UDP CoAP
        v
+-------------------+     JSON envelopes        +----------------+
| coap-mqtt-gateway | ──── MQTT QoS 1 ─────────► | MQTT Broker    |
| (UDP :5683)       |  iot/coap/traffic/{type}    | (Mosquitto)    |
|                   |  iot/coap/dropped           +----------------+
|  FilterManager    | ◄─── MQTT QoS 1 ──────────── iot-dashboard
|  (in-memory rules)|  iot/coap/control/mitigate  (mitigation publisher)
|                   | ────────────────────────────►
|                   |  iot/coap/control/ack        (enforcement ACK)
+-------------------+
```

### Filtering control loop

1. The `iot-dashboard` LLM classifier detects a `CoAP Amplification` window and publishes a `MitigateCommand` JSON to `iot/coap/control/mitigate`.
2. The gateway's control subscriber receives the command, validates the confidence threshold (≥ 0.60), and applies the rule to the `FilterManager`.
3. Every subsequent incoming CoAP packet passes through `FilterManager.ShouldAllow()` before processing. Blocked packets are silently dropped (no CoAP response) and their metadata is published to `iot/coap/dropped` for dashboard visibility.
4. The gateway publishes an acknowledgment to `iot/coap/control/ack`; the dashboard marks the mitigation as enforced.
5. Rules expire automatically after their TTL (default 5 minutes). A `clear` command lifts a rule immediately.

> **Scope — CoAP UDP only.** The gateway listens on UDP and processes **CoAP** packets exclusively, so its `FilterManager` can only enforce on CoAP traffic. The non-CoAP attack classes — **TCP Scan** and **Telnet Brute Force** — never traverse the gateway: the `coap-iot-simulator` publishes them as synthetic TCP envelopes **directly to the dashboard's MQTT ingest topics** (`iot/coap/traffic/scan`, `iot/coap/traffic/telnet`), the same way the MQTT attacks are injected. The dashboard may still propose a `block` for their source IP, but enforcement here is **advisory** — the gateway cannot drop TCP traffic it never sees. Real enforcement would need a separate TCP control point, which is out of scope for this UDP gateway.

## Project structure

```
coap-mqtt-gateway/
├── go.mod
├── cmd/gateway/main.go             CLI entry point
└── internal/
    ├── coap/message.go             CoAP RFC 7252 encoder/decoder
    ├── config/config.go            Runtime configuration
    ├── control/subscriber.go       MQTT control subscriber (mitigate commands → FilterManager)
    ├── envelope/envelope.go        JSON packet envelope + heuristics
    ├── filter/
    │   ├── rule.go                 FilterRule struct (action, TTL, IP, resource)
    │   ├── manager.go              FilterManager — ShouldAllow(), Apply(), TTL sweeper
    │   └── rate_counter.go         Sliding-window per-IP rate limiter
    ├── gateway/server.go           CoAP UDP server + MQTT bridge + packet filtering
    ├── mqtt/publisher.go           Paho MQTT client wrapper (Publish + PublishRaw)
    └── sensors/sensors.go          Simulated sensor data generators
```

## Prerequisites

- Go 1.25.5 or later
- An MQTT broker (e.g. [Mosquitto](https://mosquitto.org/))

## Build

```bash
cd coap-mqtt-gateway
go build -o gateway ./cmd/gateway
```

## Usage

```bash
./gateway [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-listen-ip` | `127.0.0.1` | IP the CoAP UDP server binds to |
| `-listen-port` | `5683` | UDP port to listen on |
| `-mqtt-broker` | `tcp://localhost:1883` | MQTT broker URL |
| `-mqtt-client-id` | `coap-mqtt-gw` | MQTT client identifier |
| `-mqtt-username` | `""` | MQTT username (optional) |
| `-mqtt-password` | `""` | MQTT password (optional) |
| `-mqtt-topic` | `iot/coap/traffic` | MQTT topic prefix for traffic envelopes |
| `-mqtt-qos` | `1` | MQTT QoS: 0, 1, or 2 |
| `-verbose` | `false` | Print per-packet debug lines |

### Example: normal sensor traffic

```bash
# Terminal 1: start Mosquitto
mosquitto

# Terminal 2: subscribe to all gateway traffic
mosquitto_sub -t 'iot/coap/traffic/#' -v

# Terminal 3: start the gateway
./gateway -listen-port 5684 -mqtt-broker tcp://localhost:1883 -verbose

# Terminal 4: run the simulator against the gateway
cd ../coap-iot-simulator
go run ./cmd/simulator -mode normal -server-ip 127.0.0.1 -server-port 5684 -sensors 2
```

### Example: CoAP amplification attack

```bash
# Gateway running on port 5684 (same as above)

# Run the attack simulator
cd ../coap-iot-simulator
go run ./cmd/simulator -mode attack -victim-ip 127.0.0.1 -victim-port 5684 -reflectors 5 -rate 500 -duration 5s
```

Attack packets appear on `iot/coap/traffic/unknown` with `ip_flags: "0x00"`, `ip_ttl: 251`, and `label: "CoAP Amplification"`.

## MQTT topic structure

```
iot/coap/traffic/temperature      # /sensors/temperature requests + responses
iot/coap/traffic/humidity         # /sensors/humidity
iot/coap/traffic/pressure         # /sensors/pressure
iot/coap/traffic/motion           # /sensors/motion
iot/coap/traffic/unknown          # Attack traffic or unrecognized paths
iot/coap/dropped                  # Packets silently dropped by an active filter rule

iot/coap/control/mitigate         # Inbound: mitigation commands from iot-dashboard
iot/coap/control/ack              # Outbound: enforcement acknowledgments to iot-dashboard
```

## Mitigation command wire format

Commands received on `iot/coap/control/mitigate`:

```json
{
  "action": "rate_limit",
  "source_ip": "172.18.0.5",
  "resource": "",
  "max_rps": 10,
  "ttl_seconds": 300,
  "reason": "coap_amplification_detected",
  "confidence": 0.95,
  "timestamp": "2026-04-08T12:00:00Z"
}
```

| Field | Description |
|-------|-------------|
| `action` | `block`, `rate_limit`, `restrict_resource`, or `clear` |
| `source_ip` | Target IP for `block` / `rate_limit` rules |
| `resource` | Target CoAP URI path for `restrict_resource` rules |
| `max_rps` | Max requests per second for `rate_limit` |
| `ttl_seconds` | Rule lifetime; defaults to 300s if 0 |
| `confidence` | LLM confidence (gateway rejects < 0.60) |

Acknowledgment published to `iot/coap/control/ack`:

```json
{
  "action": "rate_limit",
  "source_ip": "172.18.0.5",
  "resource": "",
  "applied_at": "2026-04-08T12:00:00Z",
  "expires_at": "2026-04-08T12:05:00Z"
}
```

## FilterManager behaviour

### Rule evaluation order (`ShouldAllow`)

1. IP `block` — deny immediately, no response
2. IP `rate_limit` — deny if request rate exceeds `max_rps` over a 1-second sliding window
3. Resource `restrict_resource` — deny all requests to a specific CoAP URI path
4. Default — allow

### Dropped packet handling

When a packet is denied, the gateway:

- Publishes the envelope metadata to `iot/coap/dropped` (dashboard retains visibility)
- Returns without sending any CoAP response (silent drop prevents amplifying the attack)

### TTL and expiry

Every rule carries an `ExpiresAt` timestamp. A background goroutine sweeps expired rules every 30 seconds. A `clear` command removes the rule immediately regardless of TTL.

## JSON envelope schema

Each MQTT message on `iot/coap/traffic/#` contains a JSON object:

```json
{
  "timestamp_ns": 1743760763058744505,
  "timestamp_human": "Apr 04, 2026 08:19:23.058744505 GMT",
  "frame_len": 70,
  "protocols": "eth:ethertype:ip:udp:coap",
  "eth_src": "0c:03:36:87:01:5c",
  "eth_dst": "02:42:82:75:d1:00",
  "ip_src": "127.0.0.1",
  "ip_dst": "127.0.0.1",
  "ip_flags": "0x02",
  "ip_ttl": 61,
  "ip_proto": 17,
  "ip_checksum": "0x6749",
  "udp_src_port": 41086,
  "udp_dst_port": 5683,
  "coap_type": 0,
  "coap_type_name": "CON",
  "coap_code": "0.01",
  "coap_message_id": 1,
  "coap_token": "00000001",
  "coap_uri_path": "/sensors/temperature",
  "coap_payload": "",
  "coap_payload_len": 0,
  "coap_raw_len": 28,
  "label": "Benign",
  "device_id": "temperature"
}
```

## TTL and IP flags heuristic

User-space UDP sockets do not expose IP-level headers. The gateway assigns TTL and IP flags based on CoAP message characteristics:

| Traffic pattern | `ip_flags` | `ip_ttl` | Detection rule |
|----------------|-----------|---------|---------------|
| Benign (CON GET, ACK response) | `0x02` (DF) | 61 / 64 | Default |
| CoAP Amplification (NON 2.05 Content) | `0x00` | 251 | `type=NON AND code=2.05` |

The source port check (`srcPort == 5683`) is intentionally omitted: the attack simulator uses `net.Dial()` which gets an OS-assigned ephemeral port, so the NON + 2.05 combination alone is the reliable attack signature.
