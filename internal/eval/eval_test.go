package eval

import (
	"testing"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/detect"
	"github.com/jakekiernan/token-theft-detector/internal/synth"
)

func TestScoreMatchAndMiss(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	labels := []synth.Label{
		{ID: "l1", RuleID: "TTD-001", SubjectID: "fam", Start: start, End: start.Add(time.Minute)},
		{ID: "l2", RuleID: "TTD-002", SubjectID: "sess", Start: start, End: start.Add(time.Minute)},
	}
	dets := []detect.Detection{
		{RuleID: "TTD-001", SubjectID: "fam", Timestamp: start.Add(30 * time.Second)},
		{RuleID: "TTD-003", SubjectID: "other", Timestamp: start},
	}
	r := Score(labels, dets)
	if r.ByRule["TTD-001"].TP != 1 {
		t.Fatalf("tp: %+v", r)
	}
	if r.ByRule["TTD-002"].FN != 1 {
		t.Fatalf("fn: %+v", r)
	}
	if r.ByRule["TTD-003"].FP != 1 {
		t.Fatalf("fp: %+v", r)
	}
}
