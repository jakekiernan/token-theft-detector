package ingest

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/adapter"
	"github.com/jakekiernan/token-theft-detector/internal/detect"
)

func sessionLine(id, kind string, at time.Time) string {
	return fmt.Sprintf(`{"event_id":%q,"timestamp":%q,"source":"normalized","event_type":%q,"outcome":"success","actor_id":"u1","client_id":"app","session_id":"s1","device_id":"d1","user_agent":"ua","asn":1}`,
		id, at.Format(time.RFC3339), kind)
}

func TestQuietDayIsNotSkew(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	input := strings.Join([]string{
		sessionLine("a", "session_start", t0),
		sessionLine("b", "session_use", t0.Add(50*time.Hour)),
		sessionLine("c", "session_use", t0.Add(51*time.Hour)),
	}, "\n")
	batch, err := BatchReader(strings.NewReader(input), adapter.FormatNormalized, detect.NewEngine(detect.DefaultConfig()))
	if err != nil {
		t.Fatal(err)
	}
	stream, err := Stream(strings.NewReader(input), adapter.FormatNormalized, detect.NewEngine(detect.DefaultConfig()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if batch.Stats.Processed != 3 || stream.Stats.Processed != 3 {
		t.Fatalf("processed batch=%d stream=%d", batch.Stats.Processed, stream.Stats.Processed)
	}
}

// A far-future event must not push the reorder watermark forward, which would
// release later events before their order is settled.
func TestFarFutureEventDoesNotBreakOrdering(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	input := strings.Join([]string{
		sessionLine("start", "session_start", t0),
		sessionLine("future", "session_use", time.Now().UTC().Add(72*time.Hour)),
		sessionLine("use", "session_use", t0.Add(90*time.Second)),
		sessionLine("logout", "logout", t0.Add(60*time.Second)),
	}, "\n")
	cfg := detect.DefaultConfig()
	cfg.RevokeSkew = time.Second
	res, err := Stream(strings.NewReader(input), adapter.FormatNormalized, detect.NewEngine(cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.RejectedSkew != 1 {
		t.Fatalf("skew rejects=%d", res.Stats.RejectedSkew)
	}
	for _, d := range res.Detections {
		if d.RuleID == detect.IDUseAfterRevoke {
			return
		}
	}
	t.Fatalf("use after logout was missed: %+v", res.Detections)
}
