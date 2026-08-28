package coap

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	"net"
	"sync/atomic"
	"time"

	"coap-iot-simulator/internal/logger"
	"coap-iot-simulator/internal/rngutil"
	"coap-iot-simulator/internal/sensors"
)

// ethOverhead is the sum of Ethernet (14), IP (20), and UDP (8) header bytes
// added to every CoAP payload to compute the total frame length.
const ethOverhead = 42

// Server is a minimal CoAP UDP server that responds to sensor GET requests.
// It simulates the IoT gateway / cloud endpoint on the network.
type Server struct {
	ip      string
	port    int
	mac     string // simulated server MAC address
	log     *logger.Logger
	verbose bool
	seed    int64
	request atomic.Uint64
}

// NewServer creates a Server that will listen on ip:port.
func NewServer(ip string, port int, l *logger.Logger, seed int64, verbose bool) *Server {
	return &Server{
		ip:      ip,
		port:    port,
		mac:     "02:42:82:75:d1:00",
		log:     l,
		seed:    seed,
		verbose: verbose,
	}
}

// Start begins listening for CoAP packets and blocks until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	addr := fmt.Sprintf("%s:%d", s.ip, s.port)
	conn, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return fmt.Errorf("coap server listen %s: %w", addr, err)
	}
	defer conn.Close()

	log.Printf("[Server] CoAP server listening on %s", addr)

	// Close the connection when ctx is done so ReadFrom unblocks.
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	buf := make([]byte, 1500)
	for {
		n, remote, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil // clean shutdown
			}
			return fmt.Errorf("coap server read: %w", err)
		}

		raw := make([]byte, n)
		copy(raw, buf[:n])
		go s.handle(conn, remote, raw)
	}
}

func (s *Server) handle(conn net.PacketConn, remote net.Addr, raw []byte) {
	msg, err := Decode(raw)
	if err != nil {
		return
	}
	if msg.Code != CodeGET {
		return // only serve GET in this simulation
	}

	udpRemote := remote.(*net.UDPAddr)
	rng := rand.New(rand.NewSource(rngutil.DeriveSeed(s.seed, 700+s.request.Add(1))))
	clientMAC := randMAC(rng)
	path := msg.URIPath()
	reading := sensors.ReadingByPathRNG(path, rng)
	payload := []byte(reading)

	// Log the incoming GET request
	s.log.Log(logger.Packet{
		Timestamp:  time.Now(),
		FrameLen:   ethOverhead + len(raw),
		Protocols:  "eth:ethertype:ip:udp:coap",
		EthSrc:     clientMAC,
		EthDst:     s.mac,
		IPSrc:      udpRemote.IP.String(),
		IPDst:      s.ip,
		IPFlags:    "0x02",
		IPTTL:      61,
		IPProto:    17,
		IPChecksum: randChecksum(rng),
		UDPSrcPort: udpRemote.Port,
		UDPDstPort: s.port,
		Label:      "Benign",
		CoAPType:   "CON",
		CoAPCode:   "0.01",
	})

	if s.verbose {
		log.Printf("[Server] GET %s from %s -> %q", path, remote, reading)
	}

	// Build and send 2.05 Content response
	resp := NewACKContent(msg.MessageID, msg.Token, payload)
	respRaw := resp.Encode()
	if _, err := conn.WriteTo(respRaw, remote); err != nil {
		return
	}

	// Log the outgoing response
	s.log.Log(logger.Packet{
		Timestamp:  time.Now(),
		FrameLen:   ethOverhead + len(respRaw),
		Protocols:  "eth:ethertype:ip:udp:coap:data-text-lines",
		EthSrc:     s.mac,
		EthDst:     clientMAC,
		IPSrc:      s.ip,
		IPDst:      udpRemote.IP.String(),
		IPFlags:    "0x02",
		IPTTL:      64,
		IPProto:    17,
		IPChecksum: randChecksum(rng),
		UDPSrcPort: s.port,
		UDPDstPort: udpRemote.Port,
		Label:      "Benign",
		CoAPType:   "ACK",
		CoAPCode:   "2.05",
	})
}

func randChecksum(rng *rand.Rand) string {
	return fmt.Sprintf("0x%04x", rng.Intn(0xFFFF))
}

func randMAC(rng *rand.Rand) string {
	return fmt.Sprintf("0c:03:36:%02x:%02x:%02x",
		rng.Intn(256), rng.Intn(256), rng.Intn(256))
}
