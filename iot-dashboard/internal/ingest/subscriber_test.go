package ingest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"iot-dashboard/internal/config"
)

func TestNewSubscriberRejectsNonPositiveInterval(t *testing.T) {
	for _, interval := range []string{"0s", "-1s"} {
		t.Run(interval, func(t *testing.T) {
			_, err := NewSubscriber(&config.Config{BatchInterval: interval}, &recordingFlusher{})
			if err == nil {
				t.Fatalf("NewSubscriber() accepted BatchInterval %q", interval)
			}
		})
	}
}

type recordingFlusher struct {
	mu          sync.Mutex
	failures    int
	attempts    [][]PacketEnvelope
	contexts    []error
	completedCh chan []PacketEnvelope
}

func (f *recordingFlusher) BatchInsert(ctx context.Context, packets []PacketEnvelope) (int64, error) {
	copyOfPackets := append([]PacketEnvelope(nil), packets...)

	f.mu.Lock()
	f.attempts = append(f.attempts, copyOfPackets)
	f.contexts = append(f.contexts, ctx.Err())
	if f.failures > 0 {
		f.failures--
		f.mu.Unlock()
		return 0, errors.New("temporary database failure")
	}
	completedCh := f.completedCh
	f.mu.Unlock()

	if completedCh != nil {
		completedCh <- copyOfPackets
	}
	return int64(len(packets)), nil
}

func newTestSubscriber(flusher Flusher, batchSize int) *Subscriber {
	return &Subscriber{
		flusher:      flusher,
		batchSize:    batchSize,
		interval:     time.Hour,
		flushSignal:  make(chan struct{}, 1),
		buffer:       make([]PacketEnvelope, 0, batchSize),
		droppedTopic: "iot/coap/dropped",
	}
}

func testEnvelope(id string) PacketEnvelope {
	return PacketEnvelope{DeviceID: id}
}

func TestThresholdFlushIsCoalescedAndOrdered(t *testing.T) {
	flusher := &recordingFlusher{completedCh: make(chan []PacketEnvelope, 1)}
	s := newTestSubscriber(flusher, 2)

	s.ingestEnvelope(testEnvelope("one"))
	if got := len(s.flushSignal); got != 0 {
		t.Fatalf("flush signal before threshold = %d, want 0", got)
	}
	s.ingestEnvelope(testEnvelope("two"))
	s.ingestEnvelope(testEnvelope("three"))
	if got := len(s.flushSignal); got != 1 {
		t.Fatalf("coalesced flush signals = %d, want 1", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()

	select {
	case batch := <-flusher.completedCh:
		if got := deviceIDs(batch); !equalStrings(got, []string{"one", "two", "three"}) {
			t.Fatalf("flushed order = %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for threshold flush")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("subscriber did not stop")
	}
	if got := s.TotalInserted(); got != 3 {
		t.Fatalf("TotalInserted() = %d, want 3", got)
	}
}

func TestFlushFailureRequeuesAheadOfNewPackets(t *testing.T) {
	flusher := &recordingFlusher{failures: 1}
	s := newTestSubscriber(flusher, 10)
	s.buffer = append(s.buffer, testEnvelope("one"), testEnvelope("two"))

	s.flush(context.Background())
	s.ingestEnvelope(testEnvelope("three"))

	s.mu.Lock()
	requeued := append([]PacketEnvelope(nil), s.buffer...)
	s.mu.Unlock()
	if got := deviceIDs(requeued); !equalStrings(got, []string{"one", "two", "three"}) {
		t.Fatalf("requeued order = %v", got)
	}

	s.flush(context.Background())
	flusher.mu.Lock()
	attempts := append([][]PacketEnvelope(nil), flusher.attempts...)
	flusher.mu.Unlock()
	if len(attempts) != 2 {
		t.Fatalf("BatchInsert attempts = %d, want 2", len(attempts))
	}
	if got := deviceIDs(attempts[1]); !equalStrings(got, []string{"one", "two", "three"}) {
		t.Fatalf("retry order = %v", got)
	}
	if got := s.TotalInserted(); got != 3 {
		t.Fatalf("TotalInserted() = %d, want 3", got)
	}
}

func TestRunUsesFreshContextForShutdownFlush(t *testing.T) {
	flusher := &recordingFlusher{}
	s := newTestSubscriber(flusher, 10)
	s.buffer = append(s.buffer, testEnvelope("final"))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Run(ctx)

	flusher.mu.Lock()
	defer flusher.mu.Unlock()
	if len(flusher.contexts) != 1 {
		t.Fatalf("shutdown BatchInsert calls = %d, want 1", len(flusher.contexts))
	}
	if flusher.contexts[0] != nil {
		t.Fatalf("shutdown flush context was already cancelled: %v", flusher.contexts[0])
	}
}

func deviceIDs(packets []PacketEnvelope) []string {
	ids := make([]string, len(packets))
	for i, packet := range packets {
		ids[i] = packet.DeviceID
	}
	return ids
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
