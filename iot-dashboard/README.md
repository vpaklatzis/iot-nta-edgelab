# IoT dashboard

Go backend and React UI for traffic ingestion and two-second window
classification. The dashboard subscribes to MQTT envelopes, batches writes into
TimescaleDB, and serves packet/classification views, CSV exports, and live stats.
It supports llama.cpp and the classical HTTP sidecar used for GB, RF, and
GaussianNB. See the [root quickstart](../README.md) for container deployment.

## Data flow and boundaries

```text
gateway CoAP envelopes ------+
synthetic MQTT/TCP envelopes -+--> MQTT subscriber --> TimescaleDB coap_packets
                                                        |
                                           two-second window formatter
                                                        |
                                    protocol prompt --> inference backend
                                                        |
                                          llm_classifications --> API/UI
```

The classifier polls every five seconds by default and processes up to ten
windows per cycle. It selects the CoAP, MQTT, or TCP prompt from the window's
dominant protocol. Formatting anonymizes addresses in prompts; stored packet
envelopes retain their source metadata. The `llm_classifications` table name is
shared by both inference backends.

Gateway filtering is available through MQTT control commands, but this server
does not create mitigation proposals, expose operator mutation endpoints, or
persist acknowledgments. The UI's mitigation area explains that boundary.
MQTT/TCP/Telnet envelopes bypass the UDP gateway and are outside its filtering
scope. Gateway-dropped packet envelopes are ingested from `iot/coap/dropped`.

LLM responses without a `Confidence` field receive a parser placeholder of
`0.85`; this is not calibrated confidence. The classical adapter records the
selected estimator probability and model identity. See the
[classical model scope](../docs/MODELS.md) and [published results](../docs/results/README.md).

## Configuration

The standalone Go server reads environment variables. Compose supplies its own
values, so distinguish the standalone defaults below from root `.env` settings.

| Variable | Standalone default | Purpose |
|---|---|---|
| `HTTP_ADDR` | `:8080` | HTTP listen address |
| `DATABASE_URL` | `postgres://postgres:password@localhost:5432/iotdb?sslmode=disable` | PostgreSQL connection |
| `MQTT_BROKER` | `tcp://localhost:1883` | Broker URL |
| `MQTT_CLIENT_ID` | `iot-dashboard` | Subscriber identifier |
| `MQTT_USERNAME`, `MQTT_PASSWORD` | Empty | Optional broker credentials |
| `MQTT_TOPIC_FILTER` | `iot/coap/traffic/#` | Traffic subscription |
| `MQTT_DROPPED_TOPIC` | `iot/coap/dropped` | Dropped-packet subscription |
| `BATCH_SIZE`, `BATCH_INTERVAL` | `500`, `100ms` | Ingestion batch limits |
| `STATIC_DIR` | `/app/frontend/dist` | Built frontend directory |
| `LLM_ENABLED` | Disabled | Set exactly `true` to enable either inference backend |
| `CLASSIFIER_BACKEND` | `llm` | `llm` or `gb` classical HTTP adapter |
| `GB_CLASSIFIER_URL` | `http://gb-classifier:8090` | Classical endpoint reachable by the Go process |
| `LLM_BASE_URL` | `http://localhost:8080/v1` | OpenAI-compatible inference API |
| `LLM_MODEL` | `nemotron-nta` | API model identifier; Compose sets `gemma-4-e2b-it` |
| `CLASSIFY_INTERVAL`, `CLASSIFY_BATCH_SIZE` | `5s`, `10` | Poll interval and windows per cycle |
| `VERBOSE` | Disabled | Set exactly `true` for debug logs |

Compose serves the dashboard at `http://127.0.0.1:8085` by default while retaining
container port `8080`. Its `.env` controls `DASHBOARD_HOST_PORT`, database
credentials/host port, and classifier selection. Merely selecting `gb` or
disabling inference does not remove the Compose dependency on `llama-cpp`;
use the explicit `--no-deps` startup in the root quickstart.

## Local development

Install Go 1.25.5+ and Node.js 22. From the repository root, create/edit `.env`
as shown in the root quickstart and start only the infrastructure:

If a Compose dashboard or llama.cpp is already running, first stop those two
with `docker compose stop dashboard llama-cpp`. The local dashboard otherwise
reuses the MQTT client ID, and an existing llama.cpp may occupy HTTP port `8080`.

```bash
docker compose up -d --build --wait mosquitto timescaledb gateway
```

For a local Go process, set a host-reachable `DATABASE_URL` using the same user,
password, database, and host port as `.env`; URL-encode special characters in
credentials. Compose's internal hostname `timescaledb` is not the host endpoint.
Build and run the backend from `iot-dashboard/`:

```bash
cd iot-dashboard
go build -o server ./cmd/server
export DATABASE_URL='postgres://postgres:YOUR_LOCAL_PASSWORD@127.0.0.1:5432/iotdb?sslmode=disable'
HTTP_ADDR=:8080 STATIC_DIR=frontend/dist LLM_ENABLED=false ./server
```

In another terminal, from `iot-dashboard/frontend/`:

```bash
npm ci
npm run dev
```

Open `http://localhost:5173`; Vite proxies `/api` to the local backend on `8080`.
For static serving, run `npm run build` and open backend port `8080` instead.
The Docker image copies frontend assets alongside the Go binary; the assets
are not embedded into the executable.

For local LLM classification, serve the selected GGUF on a different port:
the Go HTTP server and llama.cpp must not both bind `8080`. For example, start
the Compose inference service on host `8081`, after satisfying the
[model prerequisites](../docs/MODELS.md):

```bash
LLAMA_HOST_PORT=8081 docker compose up -d llama-cpp
```

That command runs from the repository root. Restart the local backend from
`iot-dashboard/`, retaining the `DATABASE_URL` export:

```bash
HTTP_ADDR=:8080 STATIC_DIR=frontend/dist LLM_ENABLED=true \
  CLASSIFIER_BACKEND=llm LLM_BASE_URL=http://127.0.0.1:8081/v1 \
  LLM_MODEL=gemma-4-e2b-it ./server
```

For classical inference, use the CPU Compose quickstart or a host-side sidecar
as documented in [MODELS.md](../docs/MODELS.md). Compose's sidecar is exposed only
inside its network; its hostname is not a host-side Go endpoint.

## API and storage

| Route | Response |
|---|---|
| `GET /api/packets` | Paginated, filtered packets |
| `GET /api/packets.csv` | Packet CSV export |
| `GET /api/stats` | Packet and drop counters |
| `GET /api/events` | Server-sent stats events |
| `GET /api/classifications` | Paginated window predictions |
| `GET /api/classifications.csv` | Classification CSV export |
| `GET /api/classifications/stats` | Classification aggregates |
| `GET /api/health` | Database reachability: `200` or `503` |

List/export handlers support time and label filters; the source handlers and
UI define the complete parameter set. `/api/health` does not verify model
readiness. Inspect sidecar health or llama.cpp `/health` separately.

[internal/db/schema.sql](internal/db/schema.sql) is embedded and applied at
startup. It defines `coap_packets` and `llm_classifications`, TimescaleDB
hypertables, indexes, and packet compression. Packet fields cover CoAP, MQTT,
and TCP; prediction records retain labels, model name, raw response, confidence,
and latency. Classification statistics compare against stored heuristic labels.

## Tests and capture tooling

From `iot-dashboard/`, run `go test ./...`. From `frontend/`, run `npm ci` then
`npm run build`. The capture CLI can be built with
`go build -o capture ./cmd/capture`; `./capture -h` lists its options.
The [reproduction pipeline](../IoT-NTA-Edge/PIPELINE.md) documents how runners
use it for frozen-window captures and persisted classification audits.
