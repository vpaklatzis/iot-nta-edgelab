package attack

import (
	"context"
	"encoding/csv"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"coap-iot-simulator/internal/coap"
	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/logger"
)

// TestAmplificationDecoyEmitsPOSTThenResponse locks the live paired-decoy
// transport to one request and one reflected response. POST is intentional:
// the gateway publishes all CoAP methods, but only synthesizes replies to GET,
// while the deployed formatter maps both 0.01 and 0.02 to <REQ>.
func TestAmplificationDecoyEmitsPOSTThenResponse(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("ListenUDP() error = %v", err)
	}
	defer listener.Close()
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}

	logPath := filepath.Join(t.TempDir(), "traffic.csv")
	packetLog, err := logger.New(logPath)
	if err != nil {
		t.Fatalf("logger.New() error = %v", err)
	}

	cfg := &config.Config{
		Seed:               4242,
		VictimIP:           "127.0.0.1",
		VictimPort:         listener.LocalAddr().(*net.UDPAddr).Port,
		NumReflectors:      1,
		AttackRate:         1,
		AmpDecoyRatio:      1,
		CoAPPayloadProfile: "small",
	}
	a := New(cfg, packetLog, false)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.reflector(ctx, 0, "192.168.0.1", 1)
	}()

	readMessage := func() *coap.Message {
		t.Helper()
		buf := make([]byte, 2048)
		n, _, readErr := listener.ReadFromUDP(buf)
		if readErr != nil {
			cancel()
			<-done
			t.Fatalf("ReadFromUDP() error = %v", readErr)
		}
		msg, decodeErr := coap.Decode(buf[:n])
		if decodeErr != nil {
			cancel()
			<-done
			t.Fatalf("Decode() error = %v", decodeErr)
		}
		return msg
	}

	request := readMessage()
	response := readMessage()
	cancel()
	<-done
	if err := packetLog.Close(); err != nil {
		t.Fatalf("logger.Close() error = %v", err)
	}

	if request.Type != coap.TypeNON || request.Code != coap.CodePOST {
		t.Fatalf("first datagram type/code = %d/%#x, want NON/POST", request.Type, request.Code)
	}
	if response.Type != coap.TypeNON || response.Code != coap.Code205 {
		t.Fatalf("second datagram type/code = %d/%#x, want NON/2.05", response.Type, response.Code)
	}

	file, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("os.Open(log) error = %v", err)
	}
	defer file.Close()
	records, err := csv.NewReader(file).ReadAll()
	if err != nil {
		t.Fatalf("ReadAll(log) error = %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("CSV records = %d, want header + request + response", len(records))
	}
	if got := records[1][len(records[1])-1]; got != "0.02" {
		t.Fatalf("logged decoy coap.code = %q, want 0.02", got)
	}
	if got := records[2][len(records[2])-1]; got != "2.05" {
		t.Fatalf("logged response coap.code = %q, want 2.05", got)
	}
}
