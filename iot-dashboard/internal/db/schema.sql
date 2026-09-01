-- TimescaleDB schema for IoT CoAP packet storage.
-- Applied automatically on server startup via migrate().

CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;

-- Main packet table. All fields mirror the JSON envelope published by
-- coap-mqtt-gateway, which in turn mirrors the GothamDataset2025 schema.
CREATE TABLE IF NOT EXISTS coap_packets (
    id              BIGSERIAL       NOT NULL,
    timestamp_ns    BIGINT          NOT NULL,   -- Unix nanoseconds (hypertable partition key)
    timestamp_human TEXT            NOT NULL,
    frame_len       INTEGER,
    protocols       TEXT,
    eth_src         TEXT,
    eth_dst         TEXT,
    ip_src          TEXT,
    ip_dst          TEXT,
    ip_flags        TEXT,
    ip_ttl          SMALLINT,
    ip_proto        SMALLINT,
    ip_checksum     TEXT,
    udp_src_port    INTEGER,
    udp_dst_port    INTEGER,
    coap_type       SMALLINT,
    coap_type_name  TEXT,
    coap_code       TEXT,
    coap_message_id INTEGER,
    coap_token      TEXT,
    coap_uri_path   TEXT,
    coap_payload    TEXT,
    coap_payload_len INTEGER,
    coap_raw_len    INTEGER,
    label           TEXT,
    device_id       TEXT,
    -- TCP / MQTT fields (NULL for pure CoAP/UDP packets)
    tcp_src_port    INTEGER,
    tcp_dst_port    INTEGER,
    tcp_flags       TEXT,
    tcp_len         INTEGER,
    mqtt_msg_type   TEXT,
    mqtt_qos        SMALLINT,
    mqtt_kalive     SMALLINT,
    mqtt_msg_id     INTEGER
);

-- Convert to a TimescaleDB hypertable partitioned by timestamp_ns.
-- Each chunk covers 1 hour of nanosecond-precision time.
-- create_hypertable is idempotent with if_not_exists => true.
SELECT create_hypertable(
    'coap_packets',
    by_range('timestamp_ns', BIGINT '3600000000000'),
    if_not_exists => TRUE
);

-- Indexes for the most common query patterns.
-- TimescaleDB automatically adds an index on the partition column;
-- we add covering indexes for label and source IP filtering.
CREATE INDEX IF NOT EXISTS idx_packets_label_ts
    ON coap_packets (label, timestamp_ns DESC);

CREATE INDEX IF NOT EXISTS idx_packets_ip_src_ts
    ON coap_packets (ip_src, timestamp_ns DESC);

CREATE INDEX IF NOT EXISTS idx_packets_device_ts
    ON coap_packets (device_id, timestamp_ns DESC);

-- Enable TimescaleDB compression on chunks older than 1 hour.
-- This dramatically reduces storage for historical attack data.
ALTER TABLE coap_packets SET (
    timescaledb.compress,
    timescaledb.compress_orderby = 'timestamp_ns DESC',
    timescaledb.compress_segmentby = 'label'
);

SELECT add_compression_policy('coap_packets',
    compress_after => BIGINT '3600000000000',
    if_not_exists => TRUE
);

-- LLM classification results for traffic windows.
-- Each row represents one 2-second flow window classified by the fine-tuned model.
CREATE TABLE IF NOT EXISTS llm_classifications (
    id               BIGSERIAL NOT NULL,
    window_start_ns  BIGINT    NOT NULL,   -- Start of the 2s window (nanoseconds)
    window_end_ns    BIGINT    NOT NULL,   -- End of the 2s window (nanoseconds)
    packet_count     INTEGER   NOT NULL,   -- Number of packets in this window
    llm_label        TEXT      NOT NULL,   -- "Benign" or "CoAP Amplification"
    heuristic_label  TEXT,                 -- Majority gateway label for comparison
    raw_response     TEXT,                 -- Raw model output for audit
    classified_at    BIGINT    NOT NULL,   -- When the classification was performed (unix nanos)
    model_name       TEXT      NOT NULL,   -- Model identifier for provenance
    latency_ms       INTEGER,              -- LLM inference latency in milliseconds
    confidence       REAL                  -- LLM confidence score (0.0-1.0)
);

-- Add confidence to existing tables (idempotent).
ALTER TABLE llm_classifications ADD COLUMN IF NOT EXISTS confidence REAL;

SELECT create_hypertable(
    'llm_classifications',
    by_range('window_start_ns', BIGINT '3600000000000'),
    if_not_exists => TRUE
);

CREATE INDEX IF NOT EXISTS idx_llm_class_window
    ON llm_classifications (window_start_ns DESC);

CREATE INDEX IF NOT EXISTS idx_llm_class_label
    ON llm_classifications (llm_label, window_start_ns DESC);

-- Track packets dropped by the gateway FilterManager (audit trail).
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS is_dropped BOOLEAN NOT NULL DEFAULT FALSE;

-- TCP / MQTT columns (added for multi-protocol support).
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS tcp_src_port INTEGER;
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS tcp_dst_port INTEGER;
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS tcp_flags TEXT;
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS tcp_len INTEGER;
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS mqtt_msg_type TEXT;
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS mqtt_qos SMALLINT;
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS mqtt_kalive SMALLINT;
ALTER TABLE coap_packets ADD COLUMN IF NOT EXISTS mqtt_msg_id INTEGER;

CREATE INDEX IF NOT EXISTS idx_packets_dropped_ts
    ON coap_packets (is_dropped, timestamp_ns DESC);
