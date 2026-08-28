package coap

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"coap-iot-simulator/internal/logger"
	"coap-iot-simulator/internal/rngutil"
	"coap-iot-simulator/internal/sensors"
)

// globalMsgID is a process-wide counter for CoAP message IDs.
var globalMsgID uint32

// ClientOpts carries benign-realism knobs (Track 1). Zero values disable each.
type ClientOpts struct {
	Seed           int64   // resolved campaign seed; each client derives its own stream
	PayloadProfile string  // mixed (legacy), small (64-127B), or large (600-1199B)
	JitterFrac     float64 // fractional jitter on the poll interval, e.g. 0.3 = ±30%
	BurstProb      float64 // per-tick probability of a legitimate bulk/firmware burst
	BurstMin       int     // min request/response pairs in a burst
	BurstMax       int     // max request/response pairs in a burst
}

// SensorClient simulates a single Raspberry Pi IoT sensor that periodically
// sends CoAP GET requests to the server and logs both legs of each exchange.
type SensorClient struct {
	serverIP   string
	serverPort int
	id         int
	sType      sensors.Type
	srcMAC     string
	dstMAC     string // server MAC
	opts       ClientOpts
	log        *logger.Logger
	verbose    bool
	rng        *rand.Rand
}

// NewClient creates a sensor client. id is 1-based; sensorType cycles
// through all sensor types using sensors.TypeFromIndex.
func NewClient(serverIP string, serverPort, id int, opts ClientOpts, l *logger.Logger, verbose bool) *SensorClient {
	rng := rand.New(rand.NewSource(rngutil.DeriveSeed(opts.Seed, uint64(600+id))))
	return &SensorClient{
		serverIP:   serverIP,
		serverPort: serverPort,
		id:         id,
		sType:      sensors.TypeFromIndex(id - 1),
		srcMAC:     fmt.Sprintf("0c:03:36:87:%02x:%02x", id, rng.Intn(256)),
		dstMAC:     "02:42:82:75:d1:00",
		opts:       opts,
		log:        l,
		verbose:    verbose,
		rng:        rng,
	}
}

// jitter returns base scaled by a uniform factor in [1-frac, 1+frac] (floored at 10%).
func jitter(rng *rand.Rand, base time.Duration, frac float64) time.Duration {
	if frac <= 0 {
		return base
	}
	v := float64(base) * (1 + (rng.Float64()*2-1)*frac)
	if min := float64(base) * 0.1; v < min {
		v = min
	}
	return time.Duration(v)
}

// Run polls the server at a jittered interval until ctx is cancelled. With
// probability BurstProb per tick it fires a legitimate bulk/firmware burst
// (high volume, but balanced request/response).
//
// The legacy mixed profile deliberately keeps the historical socket lifecycle:
// every poll (and every burst) dials its own UDP socket. Explicit robust-v3
// payload profiles instead keep one real connected UDP socket for this sensor's
// entire Run, so visible source-port diversity reflects the number of sensors
// rather than the number of requests. No source-port metadata is synthesized.
func (c *SensorClient) Run(ctx context.Context, interval time.Duration) {
	// Randomized startup so sensors don't fire in lockstep.
	startup := time.Duration(c.rng.Int63n(int64(interval) + 1))
	select {
	case <-ctx.Done():
		return
	case <-time.After(startup):
	}

	var runConn net.Conn
	if c.reuseRunSocket() {
		conn, err := c.dial()
		if err != nil {
			if c.verbose && ctx.Err() == nil {
				log.Printf("[Sensor %d/%s] dial error: %v", c.id, c.sType, err)
			}
			return
		}
		runConn = conn
		// A connected UDP read would otherwise wait for its five-second deadline.
		// Closing on cancellation makes shutdown prompt; stopClose prevents the
		// callback from outliving a normally completed Run.
		stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer func() {
			stopClose()
			_ = conn.Close()
		}()
	}

	for {
		if c.opts.BurstProb > 0 && c.rng.Float64() < c.opts.BurstProb {
			n := c.opts.BurstMin
			if c.opts.BurstMax > c.opts.BurstMin {
				n += c.rng.Intn(c.opts.BurstMax - c.opts.BurstMin + 1)
			}
			var err error
			if runConn != nil {
				err = c.burstOn(runConn, n)
			} else {
				err = c.burst(n)
			}
			if err != nil && c.verbose && (runConn == nil || ctx.Err() == nil) {
				log.Printf("[Sensor %d/%s] burst error: %v", c.id, c.sType, err)
			}
		} else {
			var err error
			if runConn != nil {
				err = c.pollOn(runConn)
			} else {
				err = c.poll()
			}
			if err != nil && c.verbose && (runConn == nil || ctx.Err() == nil) {
				log.Printf("[Sensor %d/%s] poll error: %v", c.id, c.sType, err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(jitter(c.rng, interval, c.opts.JitterFrac)):
		}
	}
}

// reuseRunSocket is intentionally narrow: only the two explicit robust-v3
// campaign profiles alter the legacy per-poll/per-burst socket behavior.
func (c *SensorClient) reuseRunSocket() bool {
	return c.opts.PayloadProfile == "small" || c.opts.PayloadProfile == "large"
}

// exchange performs one CON GET -> ACK 2.05 round trip on conn, logging both
// legs with CoAP type/code so the windower can derive <REQ>/<RESP> direction.
func (c *SensorClient) exchange(conn net.Conn, segments ...string) error {
	localUDP := conn.LocalAddr().(*net.UDPAddr)

	msgID := uint16(atomic.AddUint32(&globalMsgID, 1))
	token := make([]byte, 4)
	binary.BigEndian.PutUint32(token, uint32(msgID))

	req := NewGETRequest(msgID, token, segments...)
	reqRaw := req.Encode()
	if _, err := conn.Write(reqRaw); err != nil {
		return fmt.Errorf("write: %w", err)
	}

	// Outgoing GET (a request leg).
	c.log.Log(logger.Packet{
		Timestamp:  time.Now(),
		FrameLen:   ethOverhead + len(reqRaw),
		Protocols:  "eth:ethertype:ip:udp:coap",
		EthSrc:     c.srcMAC,
		EthDst:     c.dstMAC,
		IPSrc:      localUDP.IP.String(),
		IPDst:      c.serverIP,
		IPFlags:    "0x02",
		IPTTL:      61,
		IPProto:    17,
		IPChecksum: c.randChecksum(),
		UDPSrcPort: localUDP.Port,
		UDPDstPort: c.serverPort,
		Label:      "Benign",
		CoAPType:   "CON",
		CoAPCode:   "0.01",
	})

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if _, err := Decode(buf[:n]); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	// Incoming 2.05 Content (a response leg).
	c.log.Log(logger.Packet{
		Timestamp:  time.Now(),
		FrameLen:   ethOverhead + n,
		Protocols:  "eth:ethertype:ip:udp:coap:data-text-lines",
		EthSrc:     c.dstMAC,
		EthDst:     c.srcMAC,
		IPSrc:      c.serverIP,
		IPDst:      localUDP.IP.String(),
		IPFlags:    "0x02",
		IPTTL:      64,
		IPProto:    17,
		IPChecksum: c.randChecksum(),
		UDPSrcPort: c.serverPort,
		UDPDstPort: localUDP.Port,
		Label:      "Benign",
		CoAPType:   "ACK",
		CoAPCode:   "2.05",
	})
	return nil
}

func (c *SensorClient) dial() (net.Conn, error) {
	return net.Dial("udp4", net.JoinHostPort(c.serverIP, fmt.Sprintf("%d", c.serverPort)))
}

// poll performs a single periodic sensor read.
func (c *SensorClient) poll() error {
	conn, err := c.dial()
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	return c.pollOn(conn)
}

func (c *SensorClient) pollOn(conn net.Conn) error {
	segments := c.responsePath("sensors", string(c.sType))
	if c.verbose {
		log.Printf("[Sensor %d/%s] GET /%s", c.id, c.sType, strings.Join(segments, "/"))
	}
	return c.exchange(conn, segments...)
}

// burst performs a legitimate high-volume episode (bulk telemetry / firmware
// pull): n back-to-back GET/response pairs to /sensors/bulk or /firmware/chunk/k.
// High packet count, large payloads — but every request has a matching response
// (balanced asymmetry), unlike a one-directional amplification flood.
func (c *SensorClient) burst(n int) error {
	conn, err := c.dial()
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	return c.burstOn(conn, n)
}

func (c *SensorClient) burstOn(conn net.Conn, n int) error {
	firmware := false
	if c.opts.PayloadProfile == "" || c.opts.PayloadProfile == "mixed" {
		firmware = c.rng.Float64() < 0.5
	}
	if c.verbose {
		log.Printf("[Sensor %d/%s] benign burst x%d (firmware=%v)", c.id, c.sType, n, firmware)
	}
	for k := 0; k < n; k++ {
		var segs []string
		if c.opts.PayloadProfile != "" && c.opts.PayloadProfile != "mixed" {
			segs = c.responsePath("sensors", "bulk")
		} else if firmware {
			segs = []string{"firmware", "chunk", fmt.Sprintf("%d", k)}
		} else {
			segs = []string{"sensors", "bulk"}
		}
		if err := c.exchange(conn, segs...); err != nil {
			return err
		}
	}
	return nil
}

// responsePath preserves legacy URI paths for the mixed profile. Explicit
// profiles encode the deterministic desired response length in a reserved URI
// understood by both the local simulator server and the live gateway. The
// request itself remains an ordinary CoAP GET and the response remains benign.
func (c *SensorClient) responsePath(legacy ...string) []string {
	var n int
	switch c.opts.PayloadProfile {
	case "small":
		n = 64 + c.rng.Intn(64)
	case "large":
		n = 600 + c.rng.Intn(600)
	default:
		return legacy
	}
	return []string{sensors.CampaignPayloadSegment, strconv.Itoa(n)}
}

func (c *SensorClient) randChecksum() string {
	return fmt.Sprintf("0x%04x", c.rng.Intn(0xFFFF))
}
