# CoAP IoT Simulator

A Go application that simulates IoT network traffic on a single host. The CoAP modes emit real UDP traffic to a gateway; the MQTT and TCP modes synthesize attack traffic by publishing packet envelopes **directly to the dashboard's MQTT ingest topic** (bypassing the CoAP UDP gateway). It operates in the following modes:

- **Normal mode** (`normal`) — Runs a CoAP UDP server and multiple sensor clients that mimic Raspberry Pi devices polling for temperature, humidity, pressure, and motion readings. All traffic is logged as `Benign`.
- **Sensors mode** (`sensors`) — Runs only the sensor clients targeting an external CoAP server (e.g. the coap-mqtt-gateway). Used in Docker Compose where the gateway is a separate container.
- **Attack mode** (`attack`) — Simulates a CoAP Amplification DDoS attack. Multiple reflector goroutines flood a victim address with CoAP NON 2.05 Content responses carrying `.well-known/core` discovery payloads. Traffic is logged as `CoAP Amplification`. Runs for a fixed duration then exits.
- **Chaos mode** (`chaos`) — Sustained, varied attack simulation. Runs indefinitely, cycling through randomly selected attack scenarios (probe, short burst, full flood, sustained, ramp-up, micro-pulses, slow drain) with random quiet periods in between. Designed to test the LLM classifier's ability to detect varied attack patterns.
- **MQTT flood mode** (`mqtt-flood`) — Publishes synthetic MQTT attack envelopes (`-mqtt-attack-type=dos` → `MQTT DoS`, `=malformed` → `MQTT Malformed Data`) to the broker's ingest topic.
- **MQTT benign mode** (`mqtt-benign`) — Publishes realistic MQTT pub/sub envelopes (CONNECT/SUBSCRIBE/PUBLISH/PINGREQ) labelled `Benign`.
- **TCP scan mode** (`tcp-scan`) — One source SYN-sweeping many hosts on ports 23/2323 (masscan / Mirai telnet sweep). Synthetic TCP envelopes published to `iot/coap/traffic/scan`, labelled `TCP Scan`.
- **Telnet brute force mode** (`telnet-bf`) — One attacker hammering one victim on TCP/23 with repeated login sessions (handshake + PSH-ACK credential pushes + teardown). Published to `iot/coap/traffic/telnet`, labelled `Telnet Brute Force`.

CoAP modes write CSV packet records using the processed CoAP schema described in
the [dataset guide](../docs/DATASETS.md). MQTT/TCP/Telnet modes publish JSON
envelopes to MQTT instead of writing that CSV. The
[Edge pipeline](../IoT-NTA-Edge/PIPELINE.md) documents capture, window formatting,
and training inputs.

## Generated classes and deployment

The simulator emits these labels. The current dashboard has separate CoAP,
MQTT, and TCP prompts; actual predictions depend on the selected
[model](../docs/MODELS.md).

| Generated label | How it is produced |
|---|---|
| Benign | `normal`/`sensors` CoAP; optional `mqtt-benign` mode |
| CoAP Amplification | `attack` / `chaos` modes (`--profile attack` / `chaos`) |
| MQTT DoS | `mqtt-flood -mqtt-attack-type=dos` |
| MQTT Malformed Data | `mqtt-flood -mqtt-attack-type=malformed` |
| TCP Scan | `tcp-scan` mode |
| Telnet Brute Force | `telnet-bf` mode |

Only benign CoAP sensors run in the default Compose stack. Attack services and
MQTT benign traffic require their respective profiles; see the
[root quickstart](../README.md). The dashboard also accepts `Other` as a
classification output; it is not a separate generator mode.

The only supported `-mqtt-attack-type` values are `dos` and `malformed`.

## Project structure

```text
coap-iot-simulator/
├── go.mod
├── cmd/
│   └── simulator/
│       └── main.go                 CLI entry point
└── internal/
    ├── attack/
    │   ├── amplification.go        CoAP Amplification burst simulator
    │   ├── chaos.go                Sustained varied attack scenario runner
    │   ├── mqtt_flood.go           MQTT DoS / Malformed envelope publisher
    │   ├── mqtt_benign.go          Benign MQTT pub/sub envelope publisher
    │   ├── tcp_scan.go             TCP/port-scan SYN-sweep envelope publisher
    │   └── telnet_bruteforce.go    Telnet brute-force session envelope publisher
    ├── coap/
    │   ├── message.go              CoAP RFC 7252 message encoder/decoder
    │   ├── server.go               UDP CoAP gateway (cloud endpoint)
    │   └── client.go               CoAP sensor client (Raspberry Pi)
    ├── config/
    │   └── config.go               Runtime configuration
    ├── logger/
    │   └── logger.go               Thread-safe CSV packet logger
    └── sensors/
        └── sensors.go              Simulated sensor data generators
```

## Prerequisites

- Go 1.25.5 or later

Go downloads the dependencies pinned by `go.mod` and `go.sum`, including the
Paho MQTT client. MQTT/TCP modes also require a reachable MQTT broker.

## Build

```bash
cd coap-iot-simulator
go build -o simulator ./cmd/simulator
go test ./...
```

## Usage

Use `./simulator -h` for the complete flag list. A positive `-seed` selects
reproducible per-client random streams; `0` selects and logs a time-based seed.
Reusing a seed does not guarantee identical wall-clock scheduling or captures.
The finite `-sensor-duration` option is available in `sensors` mode:

```bash
./simulator -mode sensors -server-ip 127.0.0.1 -server-port 5683 \
  -seed 42 -sensors 4 -interval 2s -sensor-duration 30s -log sensors.csv
```

Other campaign controls include sensor/attack jitter, source-pool size,
CoAP payload profiles, and MQTT message/payload/tiny-packet overrides. Refer to
the CLI and [reproduction pipeline](../IoT-NTA-Edge/PIPELINE.md) when matching a
specific experiment.

### Normal mode (benign IoT traffic)

Starts a CoAP server on `127.0.0.1:5683` and N sensor clients. Each sensor sends periodic GET requests and receives readings. Runs until interrupted with Ctrl-C.

```bash
./simulator -mode normal [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-server-ip` | `127.0.0.1` | IP the CoAP server binds to |
| `-server-port` | `5683` | UDP port the server listens on |
| `-sensors` | `3` | Number of concurrent sensor clients |
| `-interval` | `2s` | How often each sensor polls (e.g. `1s`, `500ms`) |
| `-log` | `traffic.csv` | Output CSV file path |
| `-verbose` | `false` | Print per-packet debug lines to stdout |

Example:

```bash
./simulator -mode normal -sensors 4 -interval 2s -log normal_traffic.csv -verbose
```

### Attack mode (CoAP Amplification)

Simulates N reflector goroutines sending CoAP NON responses to the victim at a configurable aggregate rate. Exits automatically after the specified duration.

```bash
./simulator -mode attack [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-victim-ip` | `127.0.0.1` | Victim IP address |
| `-victim-port` | `5683` | Victim CoAP port |
| `-reflectors` | `10` | Number of simulated reflector goroutines |
| `-rate` | `18000` | Total packets per second across all reflectors |
| `-duration` | `15s` | How long the burst runs before exiting |
| `-log` | `traffic.csv` | Output CSV file path |
| `-verbose` | `false` | Print per-packet debug lines to stdout |

Example:

```bash
./simulator -mode attack -reflectors 20 -rate 18000 -duration 15s -log attack_traffic.csv
```

### Chaos mode (sustained varied attacks)

Runs indefinitely (until Ctrl-C), cycling through randomly selected attack scenarios with random quiet periods in between. Each scenario produces a distinct traffic pattern that the LLM classifier must handle.

```bash
./simulator -mode chaos [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-victim-ip` | `127.0.0.1` | Victim IP address |
| `-victim-port` | `5683` | Victim CoAP port |
| `-chaos-min-pause` | `10s` | Minimum quiet period between scenarios |
| `-chaos-max-pause` | `60s` | Maximum quiet period between scenarios |
| `-log` | `traffic.csv` | Output CSV file path |
| `-verbose` | `false` | Print per-packet debug lines to stdout |

Example:

```bash
./simulator -mode chaos -victim-ip 127.0.0.1 -chaos-min-pause 10s -chaos-max-pause 60s -log chaos.csv -verbose
```

#### Scenarios

The chaos runner randomly picks from these predefined attack patterns:

| Scenario | Rate | Duration | Reflectors | What it tests |
| -------- | ---- | -------- | ---------- | ------------- |
| **probe** | 500 pkt/s | 3s | 2 | Detection at the sensitivity edge |
| **short-burst** | 8000 pkt/s | 5s | 5 | Typical small-scale attack |
| **full-flood** | 18000 pkt/s | 15s | 10 | High-confidence detection (matches GothamDataset2025) |
| **sustained** | 5000 pkt/s | 30s | 5 | Repeated classification windows at medium intensity |
| **ramp-up** | 1k → 4k → 8k → 15k | 15s total | 2 → 10 | Gradual onset, escalating severity |
| **micro-pulses** | 15000 pkt/s | 3 x 2s bursts, 3s gaps | 10 | Intermittent pattern, mixed/borderline windows |
| **slow-drain** | 2000 pkt/s | 45s | 3 | Sustained low-intensity over many classification windows |
| **single-reflector** | 40 pkt/s | 20s | 1 | Low source cardinality |
| **low-slow-probe** | 8 pkt/s | 30s | 4 | Packet counts overlapping benign traffic |
| **stealth-drain** | 20 pkt/s | 45s | 8 | Low rate, two-source metadata pool |
| **trickle** | 12 pkt/s | 30s | 3 | Low-rate trickle |

Multi-step scenarios (ramp-up, micro-pulses) execute their steps sequentially within a single round before the inter-scenario pause.

### MQTT envelope modes

These modes send synthetic packet envelopes to the lab broker's ingestion topic;
the envelopes represent MQTT behavior rather than launching raw malformed MQTT
connections against a separate victim broker. For finite example campaigns:

```bash
./simulator -mode mqtt-benign -mqtt-broker tcp://localhost:1883 \
  -seed 42 -mqtt-rate 35 -mqtt-duration 30s
./simulator -mode mqtt-flood -mqtt-broker tcp://localhost:1883 \
  -seed 42 -mqtt-attack-type dos -mqtt-rate 2000 -mqtt-duration 30s
./simulator -mode mqtt-flood -mqtt-broker tcp://localhost:1883 \
  -seed 42 -mqtt-attack-type malformed -mqtt-malformed-rate 35 -mqtt-duration 30s
```

### TCP scan mode (network scan)

Publishes synthetic SYN-probe envelopes simulating a horizontal TCP/port scan **directly to the MQTT ingest topic `iot/coap/traffic/scan`** (no CoAP gateway involved — like the MQTT modes). One source fans probes across the target subnet on the given ports; a fraction get a SYN-ACK (open) reply, the rest RST (closed). Window signature: `fanout=HIGH`, `probe=HIGH`, `data=LOW`. Exits after the duration.

```bash
./simulator -mode tcp-scan [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-mqtt-broker` | `tcp://localhost:1883` | MQTT broker URL (ingest topic) |
| `-scan-src-ip` | `192.168.35.10` | Scanner source IP |
| `-scan-subnet` | `192.168.20` | `/24` prefix to sweep (hosts `.1`–`.scan-targets`) |
| `-scan-ports` | `23,2323` | Comma-separated destination ports to probe |
| `-scan-rate` | `200` | Probe events per second |
| `-scan-targets` | `254` | Distinct victim hosts to sweep (1–254) |
| `-scan-open-ratio` | `0.1` | Fraction of probes answered SYN-ACK (rest RST) |
| `-scan-duration` | `30s` | How long the scan runs |

Example:

```bash
./simulator -mode tcp-scan -mqtt-broker tcp://localhost:1883 -scan-rate 200 -scan-targets 254 -scan-duration 30s
```

### Telnet brute force mode

Publishes synthetic TCP envelopes simulating the Mirai loader's Telnet credential brute force **directly to `iot/coap/traffic/telnet`**. One attacker repeatedly opens a session to ONE victim on port 23 — full handshake (SYN/SYN-ACK/ACK), PSH-ACK telnet credential pushes, teardown — each from a new ephemeral source port. Window signature: `fanout=LOW`, `data=HIGH`, `ports=SINGLE` on `top_port=23`. Exits after the duration.

```bash
./simulator -mode telnet-bf [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-mqtt-broker` | `tcp://localhost:1883` | MQTT broker URL (ingest topic) |
| `-telnet-src-ip` | `192.168.0.100` | Attacker (Mirai loader) IP |
| `-telnet-victim-ip` | `192.168.20.19` | Victim IP |
| `-telnet-attempts` | `5` | Login attempts (sessions) per second |
| `-telnet-duration` | `30s` | How long the brute force runs |

Example:

```bash
./simulator -mode telnet-bf -mqtt-broker tcp://localhost:1883 -telnet-attempts 5 -telnet-duration 30s
```

## CSV output format

The output CSV matches the GothamDataset2025 processed CoAP schema:

| Column | Benign example | Attack example |
|--------|---------------|----------------|
| `frame.time` | `Apr 04, 2026 08:19:23.058744505 GMT` | `Apr 04, 2026 08:19:33.343199321 GMT` |
| `frame.len` | `70` | `130` |
| `frame.protocols` | `eth:ethertype:ip:udp:coap` | `eth:ethertype:ip:udp:coap` |
| `ip.src` | `127.0.0.1` | `192.168.0.3` |
| `ip.dst` | `127.0.0.1` | `127.0.0.1` |
| `ip.flags` | `0x02` (DF set) | `0x00` |
| `ip.ttl` | `61` | `251` |
| `udp.srcport` | `41086.0` | `5683.0` |
| `udp.dstport` | `5683.0` | `5683.0` |
| `label` | `Benign` | `CoAP Amplification` |

## How the attack simulation works

In a real CoAP Amplification attack:

1. The attacker sends small CoAP GET `/.well-known/core` requests to many public CoAP servers (reflectors), spoofing the victim's IP as the source address.
2. Each reflector replies with a large resource-directory payload directed at the victim.
3. The asymmetry between the small request and the large response creates the amplification factor.

This simulator models the reflector-to-victim leg of the attack. Each reflector goroutine holds a UDP connection to the victim and continuously transmits CoAP NON 2.05 Content packets at the configured rate. The CSV logger records each packet with realistic spoofed metadata (distinct reflector IPs from `192.168.0.0/24`, TTL 251, both ports 5683) matching the patterns observed in the GothamDataset2025 captures.
