# IoT NTA Edge Lab

An IoT traffic generation, classification, and evaluation lab accompanying the
paper. Go services generate CoAP, MQTT, TCP-scan, and Telnet-brute-force traffic;
the dashboard classifies two-second windows with a language model or a CPU
classical model. The Python pipeline provides v4/v5 distillation and evaluation.

## Repository guide

| Directory | Purpose |
|---|---|
| [coap-iot-simulator](coap-iot-simulator/README.md) | Seeded multi-protocol traffic generation |
| [coap-mqtt-gateway](coap-mqtt-gateway/README.md) | CoAP UDP endpoint, MQTT bridge, and gateway filtering |
| [iot-dashboard](iot-dashboard/README.md) | Ingestion, TimescaleDB storage, classification, REST API, and React UI |
| [IoT-NTA-Edge](IoT-NTA-Edge/README.md) | Training, evaluation, classical bundles, and benchmark runners |
| [docs/results](docs/results/README.md) | Curated metrics, provenance, checksums, and table exports |

See [model acquisition](docs/MODELS.md), [dataset sources](docs/DATASETS.md), and
the [reproduction pipeline](IoT-NTA-Edge/PIPELINE.md) before reproducing experiments.
Model weights and dataset snapshots needed for LLM training are separate inputs.
The committed classical bundles support a CPU demonstration immediately.

## Architecture

```text
CoAP generator --UDP--> gateway --JSON/MQTT--+
                                           |
MQTT/TCP/Telnet generators --JSON/MQTT-------+--> Mosquitto
                                                  |
                                               dashboard
                                                  |
                                              TimescaleDB
                                                  |
                                       two-second window formatter
                                                  |
                                    llama.cpp OR classical HTTP sidecar
                                                  |
                                      stored classifications --> API/UI

MQTT control commands --> gateway filters --> MQTT acknowledgments
```

CoAP packets traverse a real UDP gateway. MQTT/TCP/Telnet generators publish
synthetic packet envelopes directly to MQTT; they do not traverse that gateway.
The gateway can block, rate-limit, or restrict CoAP resources through its MQTT
control interface. The dashboard displays traffic and predictions; operator
mitigation actions are not wired into its API or UI.

## Start a local lab

Run the following from the repository root. Install Docker Engine and Docker
Compose v2 with `--wait` support. Container builds provide their own Go, Node,
and Python toolchains. Copy the example configuration only when creating a new
local configuration, then set a local database password:

Use letters, digits, `-`, or `_` for database user/password/name values: Compose
interpolates them directly into a connection URL without URL-encoding.

```bash
cp .env.example .env
docker compose config --quiet
```

Default host bindings are loopback: dashboard `8085`, llama.cpp `8080`, MQTT
`1883`, PostgreSQL `5432`, and CoAP UDP `5683`. Change the documented variables in
`.env` to adjust ports. The MQTT broker permits anonymous access for this local
lab. Fixed container names prevent independent concurrent stacks even when
different Compose project names are supplied.

### CPU classification

The default CPU bundle is Gradient Boosting parity-v1. Start its dependencies
and sidecar, then start the dashboard with the classical adapter:

```bash
docker compose up -d --build --wait mosquitto timescaledb gateway
docker compose --profile gb up -d --build --wait gb-classifier
CLASSIFIER_BACKEND=gb LLM_ENABLED=true \
  docker compose up -d --build --no-deps dashboard
docker compose up -d --build simulator
curl --fail http://127.0.0.1:8085/api/health
```

Open <http://127.0.0.1:8085>. `CLASSIFIER_BACKEND=gb` selects the classical HTTP
adapter for GB, RF, or GaussianNB. To select a robust-v2 bundle, set its matching
`GB_BUNDLE_DIR` and `CLASSICAL_ALGORITHM` pair in `.env`, then rebuild/recreate the
sidecar. Exact pairs and evaluation scope are documented in [MODELS.md](docs/MODELS.md).
Persist `CLASSIFIER_BACKEND=gb` in `.env` if subsequent dashboard recreations
should retain CPU inference.

The sidecar health check validates the loaded bundle. Dashboard `/api/health`
checks database reachability, not classifier readiness. `LLM_ENABLED=true` gates
both classifier backends despite its legacy name.

### Monitoring without inference

Start the broker, database, and gateway using the first CPU command above, then:

```bash
LLM_ENABLED=false docker compose up -d --build --no-deps dashboard
docker compose up -d --build simulator
```

The dashboard has an unconditional Compose dependency on `llama-cpp`.
CPU and monitoring startup therefore use `--no-deps` after starting their actual
dependencies explicitly. A plain `docker compose up` selects the GPU stack.

### LLM classification on GPU

Install an NVIDIA driver and NVIDIA Container Toolkit, and acquire a compatible
GGUF as described in [MODELS.md](docs/MODELS.md). The default file is
`IoT-NTA-Edge/NTA-Final-GGUF/NTA-Gemma4-E2B-PerProto-v5-q4_k_m.gguf`;
`EDGE_MODEL_FILE` selects a filename within that directory.

```bash
CLASSIFIER_BACKEND=llm LLM_ENABLED=true docker compose up -d --build
```

The dashboard waits for llama.cpp health. The default GPU reservation is one
NVIDIA device; loading larger reference models requires suitable GPU memory and
an appropriate server configuration. No inference weights are downloaded by
Compose. Container image tags float, so record resolved image digests with new
benchmark runs.

## Traffic and shutdown

The default simulator generates benign CoAP sensor traffic. Optional profiles
are `attack`, `chaos`, `mqtt-flood`, `mqtt-benign`, `tcp-scan`, and `telnet-bf`.
For example, after starting the lab:

```bash
docker compose --profile mqtt-benign up -d --build simulator-mqtt-benign
docker compose --profile attack up --build --force-recreate simulator-attack
docker compose exec -T mosquitto mosquitto_sub -t 'iot/coap/traffic/#' -v
```

See the [simulator CLI](coap-iot-simulator/README.md) for finite campaigns,
MQTT malformed traffic, and positive `-seed` values. Seeds fix generated random
choices; concurrent scheduling and observed capture timing can still vary.
Stop the lab with `docker compose --profile '*' down`. Adding `-v` also deletes
database and log volumes.

## Reproduction and development

Follow [PIPELINE.md](IoT-NTA-Edge/PIPELINE.md) for offline tests, training,
frozen-window replay, and in-loop benchmarks. The committed
[results index](docs/results/README.md) explains which paper records can be
reconstructed from published inputs and which source captures are unavailable.

The live classical runner has a non-mutating `--dry-run`. Running it with
`--yes-reset` truncates the benchmark packet/classification tables. Compose reads
`.env`, but host scripts do not automatically export it: supply
`GB_LIVE_CAPTURE_DB` for customized DB credentials and `GB_LIVE_DASHBOARD_PORT`
or `NTA_DASHBOARD_URL` for a customized dashboard endpoint.

Local source development uses Go 1.25.5+, Node.js 22, and the Python environments
described in the Edge documentation. Use `npm ci` for the frontend. Component
READMEs provide build/test commands. [Paper-core CI](docs/CI.md) runs Go race
tests, the frontend build, offline Python tests, results verification, and
repository/security checks without starting the lab or acquiring datasets.
