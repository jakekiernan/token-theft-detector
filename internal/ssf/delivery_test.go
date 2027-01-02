package ssf

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func pushStream(id, endpoint string) *stream {
	return &stream{
		ID:              id,
		Audience:        "https://aud.example",
		Status:          statusEnabled,
		Delivery:        delivery{Method: MethodPush, EndpointURL: endpoint},
		EventsDelivered: []string{EventSessionRevoked},
	}
}

func queued(tr *Transmitter, id string) int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return len(tr.streams[id].Queue)
}

func TestFailedPushIsRetried(t *testing.T) {
	t.Parallel()
	var down atomic.Bool
	var accepted atomic.Int32
	down.Store(true)
	rx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		accepted.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer rx.Close()

	tr, _ := testTransmitter(t)
	tr.streams["s"] = pushStream("s", rx.URL)
	if err := tr.PublishDetection(testDetection()); err != nil {
		t.Fatal(err)
	}
	if n := queued(tr, "s"); n != 1 {
		t.Fatalf("queued=%d, want the failed SET kept", n)
	}
	down.Store(false)
	tr.RetryPending()
	if n := queued(tr, "s"); n != 0 || accepted.Load() != 1 {
		t.Fatalf("queued=%d accepted=%d", n, accepted.Load())
	}
}

func TestSlowReceiverDoesNotHoldTheLock(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	release := make(chan struct{})
	rx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusAccepted)
	}))
	defer rx.Close()

	tr, _ := testTransmitter(t)
	tr.streams["slow"] = pushStream("slow", rx.URL)
	published := make(chan error, 1)
	go func() { published <- tr.PublishDetection(testDetection()) }()
	<-entered

	locked := make(chan struct{})
	go func() {
		_ = queued(tr, "slow")
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Error("transmitter lock is held during a push")
	}
	close(release)
	if err := <-published; err != nil {
		t.Fatal(err)
	}
}

func TestStreamsSurviveRestart(t *testing.T) {
	t.Parallel()
	kp, err := GenerateKey("ttd-demo")
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServerConfig{
		Issuer:      "https://issuer.example",
		Audience:    "https://aud.example",
		KID:         kp.KID,
		Key:         kp.Private,
		BearerToken: "test-token",
		StatePath:   filepath.Join(t.TempDir(), "streams.json"),
	}
	tr, err := NewTransmitter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	st := pushStream("s", "")
	st.Delivery = delivery{Method: MethodPoll}
	tr.streams["s"] = st
	if err := tr.PublishDetection(testDetection()); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewTransmitter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := restarted.streams["s"]
	if got == nil || len(got.Queue) != 1 || got.Status != statusEnabled {
		t.Fatalf("stream after restart: %+v", got)
	}
}
