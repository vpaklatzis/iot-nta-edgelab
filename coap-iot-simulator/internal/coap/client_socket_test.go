package coap

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"coap-iot-simulator/internal/logger"
)

type testUDPResponder struct {
	conn  *net.UDPConn
	ports chan int
	done  chan struct{}
	once  sync.Once
}

func newTestUDPResponder(t *testing.T) *testUDPResponder {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	s := &testUDPResponder{
		conn:  conn,
		ports: make(chan int, 256),
		done:  make(chan struct{}),
	}
	go func() {
		defer close(s.done)
		buf := make([]byte, 2048)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg, err := Decode(buf[:n])
			if err != nil {
				continue
			}
			resp := NewACKContent(msg.MessageID, msg.Token, []byte("ok")).Encode()
			if _, err := conn.WriteToUDP(resp, remote); err != nil {
				return
			}
			s.ports <- remote.Port
		}
	}()
	t.Cleanup(s.stop)
	return s
}

func (s *testUDPResponder) port() int {
	return s.conn.LocalAddr().(*net.UDPAddr).Port
}

func (s *testUDPResponder) stop() {
	s.once.Do(func() {
		_ = s.conn.Close()
		<-s.done
	})
}

func newTestPacketLogger(t *testing.T) *logger.Logger {
	t.Helper()
	l, err := logger.New(t.TempDir() + "/packets.csv")
	if err != nil {
		t.Fatalf("create packet logger: %v", err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("close packet logger: %v", err)
		}
	})
	return l
}

func collectRunPorts(t *testing.T, client *SensorClient, ports <-chan int, count int) []int {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.Run(ctx, 2*time.Millisecond)
	}()

	got := make([]int, 0, count)
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for len(got) < count {
		select {
		case port := <-ports:
			got = append(got, port)
		case <-timer.C:
			cancel()
			<-done
			t.Fatalf("received %d/%d UDP requests", len(got), count)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SensorClient.Run did not stop promptly after cancellation")
	}
	return got
}

func uniquePorts(ports []int) map[int]struct{} {
	unique := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		unique[port] = struct{}{}
	}
	return unique
}

func TestExplicitProfilesReuseOneRealPortAcrossPollsAndBursts(t *testing.T) {
	for _, profile := range []string{"small", "large"} {
		t.Run(profile, func(t *testing.T) {
			server := newTestUDPResponder(t)
			client := NewClient("127.0.0.1", server.port(), 1, ClientOpts{
				Seed:           4242,
				PayloadProfile: profile,
				BurstProb:      1,
				BurstMin:       2,
				BurstMax:       2,
			}, newTestPacketLogger(t), false)

			// Six requests span three burst calls. All must originate from the
			// one OS-assigned port owned by this sensor's full Run.
			ports := collectRunPorts(t, client, server.ports, 6)
			if got := len(uniquePorts(ports)); got != 1 {
				t.Fatalf("explicit %s profile used %d source ports for %v; want 1", profile, got, ports)
			}
		})
	}
}

func TestMixedProfileKeepsLegacyPerPollSocketLifecycle(t *testing.T) {
	server := newTestUDPResponder(t)
	client := NewClient("127.0.0.1", server.port(), 1, ClientOpts{
		Seed: 4242, PayloadProfile: "mixed",
	}, newTestPacketLogger(t), false)

	ports := collectRunPorts(t, client, server.ports, 8)
	if got := len(uniquePorts(ports)); got <= 1 {
		t.Fatalf("legacy mixed profile unexpectedly reused one source port for every poll: %v", ports)
	}
}

func TestMixedProfileKeepsOneLegacySocketPerBurst(t *testing.T) {
	server := newTestUDPResponder(t)
	client := NewClient("127.0.0.1", server.port(), 1, ClientOpts{
		Seed:           4242,
		PayloadProfile: "mixed",
		BurstProb:      1,
		BurstMin:       2,
		BurstMax:       2,
	}, newTestPacketLogger(t), false)

	ports := collectRunPorts(t, client, server.ports, 6)
	for i := 0; i < len(ports); i += 2 {
		if ports[i] != ports[i+1] {
			t.Fatalf("legacy burst %d changed source port within the burst: %v", i/2, ports)
		}
	}
	if got := len(uniquePorts(ports)); got <= 1 {
		t.Fatalf("legacy mixed profile unexpectedly reused one source port across bursts: %v", ports)
	}
}

func TestRunSocketPolicyIsLimitedToExplicitProfiles(t *testing.T) {
	for _, tc := range []struct {
		profile string
		want    bool
	}{
		{"", false},
		{"mixed", false},
		{"unknown", false},
		{"small", true},
		{"large", true},
	} {
		client := profileClient(tc.profile, 42)
		if got := client.reuseRunSocket(); got != tc.want {
			t.Errorf("profile %q reuseRunSocket() = %v, want %v", tc.profile, got, tc.want)
		}
	}
}

func TestExplicitRunCancellationUnblocksOutstandingRead(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	defer conn.Close()

	client := NewClient("127.0.0.1", conn.LocalAddr().(*net.UDPAddr).Port, 1, ClientOpts{
		Seed: 4242, PayloadProfile: "small",
	}, newTestPacketLogger(t), false)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.Run(ctx, 2*time.Millisecond)
	}()

	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set server deadline: %v", err)
	}
	buf := make([]byte, 2048)
	if _, _, err := conn.ReadFromUDP(buf); err != nil {
		if errors.Is(err, net.ErrClosed) {
			t.Fatalf("server closed before receiving request: %v", err)
		}
		t.Fatalf("receive request: %v", err)
	}

	// Do not respond: cancellation must close the persistent client socket and
	// interrupt exchange's five-second read deadline.
	cancel()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cancellation did not unblock persistent UDP read")
	}
}
