// Package db provides the TimescaleDB connection pool, schema migration,
// and high-throughput batch insert via pgx's COPY protocol.
package db

import (
	"context"
	_ "embed"
	"fmt"
	"log"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"iot-dashboard/internal/ingest"
)

//go:embed schema.sql
var schemaDDL string

// packetColumns must match the column order in the INSERT / COPY statement
// and the row values returned by packetToRow().
var packetColumns = []string{
	"timestamp_ns", "timestamp_human",
	"frame_len", "protocols",
	"eth_src", "eth_dst",
	"ip_src", "ip_dst",
	"ip_flags", "ip_ttl", "ip_proto", "ip_checksum",
	"udp_src_port", "udp_dst_port",
	"coap_type", "coap_type_name", "coap_code", "coap_message_id",
	"coap_token", "coap_uri_path", "coap_payload", "coap_payload_len", "coap_raw_len",
	"label", "device_id", "is_dropped",
	"tcp_src_port", "tcp_dst_port", "tcp_flags", "tcp_len",
	"mqtt_msg_type", "mqtt_qos", "mqtt_kalive", "mqtt_msg_id",
}

// DB wraps a pgxpool for use by the API and ingestor.
type DB struct {
	Pool *pgxpool.Pool
}

// Open creates a connection pool and runs the schema migration.
func Open(ctx context.Context, connURL string) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(connURL)
	if err != nil {
		return nil, fmt.Errorf("db: parse config: %w", err)
	}
	cfg.MaxConns = 20
	cfg.MinConns = 2

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("db: ping: %w", err)
	}

	d := &DB{Pool: pool}
	if err := d.migrate(ctx); err != nil {
		return nil, fmt.Errorf("db: migrate: %w", err)
	}
	log.Println("[DB] Connected and migrated")
	return d, nil
}

// migrate applies the embedded schema DDL. All statements are idempotent
// (IF NOT EXISTS / if_not_exists => TRUE).
func (d *DB) migrate(ctx context.Context) error {
	_, err := d.Pool.Exec(ctx, schemaDDL)
	return err
}

// Close shuts down the connection pool.
func (d *DB) Close() {
	d.Pool.Close()
}

// BatchInsert writes a slice of packet envelopes using PostgreSQL's COPY
// protocol — the fastest available bulk-load method in pgx.
func (d *DB) BatchInsert(ctx context.Context, packets []ingest.PacketEnvelope) (int64, error) {
	if len(packets) == 0 {
		return 0, nil
	}

	rows := make([][]any, len(packets))
	for i, p := range packets {
		rows[i] = packetToRow(&p)
	}

	n, err := d.Pool.CopyFrom(
		ctx,
		pgx.Identifier{"coap_packets"},
		packetColumns,
		pgx.CopyFromRows(rows),
	)
	if err != nil {
		return 0, fmt.Errorf("db: copy: %w", err)
	}
	return n, nil
}

func packetToRow(p *ingest.PacketEnvelope) []any {
	return []any{
		p.TimestampNS, p.TimestampHuman,
		p.FrameLen, p.Protocols,
		p.EthSrc, p.EthDst,
		p.IPSrc, p.IPDst,
		p.IPFlags, p.IPTTL, p.IPProto, p.IPChecksum,
		p.UDPSrcPort, p.UDPDstPort,
		p.CoAPType, p.CoAPTypeName, p.CoAPCode, p.CoAPMessageID,
		p.CoAPToken, p.CoAPURIPath, p.CoAPPayload, p.CoAPPayloadLen, p.CoAPRawLen,
		p.Label, p.DeviceID, p.IsDropped,
		p.TCPSrcPort, p.TCPDstPort, p.TCPFlags, p.TCPLen,
		p.MQTTMsgType, p.MQTTQoS, p.MQTTKalive, p.MQTTMsgID,
	}
}
