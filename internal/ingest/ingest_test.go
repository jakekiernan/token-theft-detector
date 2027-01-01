package ingest

import (
	"strings"
	"testing"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/adapter"
	"github.com/jakekiernan/token-theft-detector/internal/detect"
	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

func TestReorderOutOfOrderLogout(t *testing.T) {
	t.Parallel()
	r := NewReorder(2*time.Minute, 100)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	later := schema.Event{EventID: "use", Timestamp: t0.Add(3 * time.Minute)}
	earlier := schema.Event{EventID: "logout", Timestamp: t0.Add(1 * time.Minute)}
	_ = r.Push(later)
	ready := r.Push(earlier)
	// maxSeen is 3m, watermark 1m, so logout at 1m is ready; use at 3m stays.
	if len(ready) != 1 || ready[0].EventID != "logout" {
		t.Fatalf("ready=%v", ids(ready))
	}
	flushed := r.Flush()
	if len(flushed) != 1 || flushed[0].EventID != "use" {
		t.Fatalf("flush=%v", ids(flushed))
	}
}

func TestBatchSortsBeforeDetect(t *testing.T) {
	t.Parallel()
	// Logout delivered before the earlier session start in the file; batch sorts.
	input := strings.Join([]string{
		`{"event_id":"logout","timestamp":"2026-06-01T12:10:00Z","source":"normalized","event_type":"logout","outcome":"success","actor_id":"u1","client_id":"app","session_id":"s1","device_id":"d1","user_agent":"ua","asn":1}`,
		`{"event_id":"start","timestamp":"2026-06-01T12:00:00Z","source":"normalized","event_type":"session_start","outcome":"success","actor_id":"u1","client_id":"app","session_id":"s1","device_id":"d1","user_agent":"ua","asn":1}`,
		`{"event_id":"use","timestamp":"2026-06-01T12:15:00Z","source":"normalized","event_type":"session_use","outcome":"success","actor_id":"u1","client_id":"app","session_id":"s1","device_id":"d1","user_agent":"ua","asn":1}`,
	}, "\n")
	eng := detect.NewEngine(detect.DefaultConfig())
	res, err := BatchReader(strings.NewReader(input), adapter.FormatNormalized, eng)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range res.Detections {
		if d.RuleID == detect.IDUseAfterRevoke {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected use-after-revoke after sort, got %#v", res.Detections)
	}
}

func TestStreamMalformedContinues(t *testing.T) {
	t.Parallel()
	input := "{bad\n" + `{"event_id":"e1","timestamp":"2026-06-01T12:00:00Z","source":"normalized","event_type":"session_start","outcome":"success","actor_id":"u1","client_id":"app"}` + "\n"
	eng := detect.NewEngine(detect.DefaultConfig())
	res, err := Stream(strings.NewReader(input), adapter.FormatNormalized, eng, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Events != 1 || len(res.Errors) != 1 {
		t.Fatalf("events=%d errors=%d", res.Events, len(res.Errors))
	}
}

func ids(events []schema.Event) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.EventID
	}
	return out
}
