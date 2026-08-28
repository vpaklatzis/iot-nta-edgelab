// Package logger writes simulated network packets to a CSV file whose schema
// matches the GothamDataset2025 processed CoAP capture format.
package logger

import (
	"encoding/csv"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"
)

// Packet holds the metadata for a single captured network packet.
// All fields mirror the columns in iotsim-combined-cycle-1.csv.
type Packet struct {
	Timestamp  time.Time
	FrameLen   int    // Total on-wire size including Ethernet (14) + IP (20) + UDP (8) + CoAP
	Protocols  string // e.g. "eth:ethertype:ip:udp:coap"
	EthSrc     string // MAC address xx:xx:xx:xx:xx:xx
	EthDst     string
	IPSrc      string
	IPDst      string
	IPFlags    string // "0x02" = DF set, "0x00" = none
	IPTTL      int
	IPProto    int    // 17 = UDP
	IPChecksum string // hex "0x1234"
	UDPSrcPort int
	UDPDstPort int
	Label      string // "Benign" | "CoAP Amplification"
	// CoAP semantics (appended columns; empty for non-CoAP rows). Used by the windower
	// to emit a <REQ>/<RESP> direction token so reflection asymmetry is representable.
	CoAPType string // "CON" | "NON" | "ACK" | "RST"
	CoAPCode string // e.g. "0.01" (GET) | "2.05" (Content)
}

// csvHeader matches the GothamDataset2025 CoAP CSV columns, plus coap.type/coap.code
// appended at the end (header-based readers ignore the extras; the windower reads them).
var csvHeader = []string{
	"frame.time", "frame.len", "frame.protocols",
	"eth.src", "eth.dst", "ip.dst", "ip.src",
	"ip.flags", "ip.ttl", "ip.proto", "ip.checksum", "ip.tos",
	"tcp.srcport", "tcp.dstport", "tcp.flags",
	"tcp.window_size_value", "tcp.window_size_scalefactor",
	"tcp.checksum", "tcp.options", "tcp.pdu.size",
	"udp.srcport", "udp.dstport", "label",
	"coap.type", "coap.code",
}

// Logger writes packets to a CSV file in a thread-safe manner.
type Logger struct {
	mu     sync.Mutex
	writer *csv.Writer
	file   *os.File
	count  int64
}

// New creates (or truncates) the CSV file at path and writes the header row.
func New(path string) (*Logger, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("logger: create %s: %w", path, err)
	}
	w := csv.NewWriter(f)
	if err := w.Write(csvHeader); err != nil {
		f.Close()
		return nil, fmt.Errorf("logger: write header: %w", err)
	}
	w.Flush()
	return &Logger{writer: w, file: f}, nil
}

// Log appends a packet record to the CSV file.
func (l *Logger) Log(p Packet) {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Timestamp format from dataset: "Jan 14, 2025 18:39:56.103876000 GMT"
	ts := p.Timestamp.UTC().Format("Jan 02, 2006 15:04:05.000000000 GMT")

	record := []string{
		ts,
		strconv.Itoa(p.FrameLen),
		p.Protocols,
		p.EthSrc,
		p.EthDst,
		p.IPDst, // note: dataset has ip.dst before ip.src
		p.IPSrc,
		p.IPFlags,
		strconv.Itoa(p.IPTTL),
		strconv.Itoa(p.IPProto),
		p.IPChecksum,
		"",                             // ip.tos (empty in dataset)
		"", "", "", "", "", "", "", "", // all TCP columns empty
		fmt.Sprintf("%.1f", float64(p.UDPSrcPort)), // udp.srcport as float string
		fmt.Sprintf("%.1f", float64(p.UDPDstPort)),
		p.Label,
		p.CoAPType,
		p.CoAPCode,
	}

	_ = l.writer.Write(record)
	l.writer.Flush()
	l.count++
}

// Count returns the number of packets logged so far.
func (l *Logger) Count() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

// Close flushes and closes the underlying file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.writer.Flush()
	return l.file.Close()
}
