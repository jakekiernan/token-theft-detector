package detect

import (
	"testing"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
	"github.com/jakekiernan/token-theft-detector/internal/state"
)

func TestMalformedEventRejected(t *testing.T) {
	t.Parallel()
	eng := NewEngine(DefaultConfig())
	ev := base("bad", ts(0), schema.EventSessionStart)
	ev.ActorID = ""
	if dets := eng.Process(ev); len(dets) != 0 {
		t.Fatalf("malformed event produced detections: %#v", dets)
	}
	if eng.Stats.ParseErrors != 1 {
		t.Fatalf("parse errors=%d", eng.Stats.ParseErrors)
	}
}

func TestFutureClockSkewRejected(t *testing.T) {
	t.Parallel()
	eng := NewEngine(DefaultConfig())
	first := base("e1", ts(0), schema.EventSessionStart)
	if dets := eng.Process(first); len(dets) != 0 {
		t.Fatal(dets)
	}
	future := base("e2", ts(0).Add(48*time.Hour), schema.EventSessionUse)
	future.DeviceID = "other"
	if dets := eng.Process(future); len(dets) != 0 {
		t.Fatalf("future event should be rejected, got %#v", dets)
	}
	if eng.Stats.RejectedSkew != 1 {
		t.Fatalf("skew rejects=%d", eng.Stats.RejectedSkew)
	}
}

func TestDuplicateEventIDIgnored(t *testing.T) {
	t.Parallel()
	eng := NewEngine(DefaultConfig())
	start := base("same", ts(0), schema.EventSessionStart)
	eng.Process(start)
	replay := base("same", ts(10), schema.EventSessionUse)
	replay.DeviceID = "attacker"
	if dets := eng.Process(replay); len(dets) != 0 {
		t.Fatalf("duplicate id should be ignored: %#v", dets)
	}
	if eng.Stats.DuplicateIDs != 1 {
		t.Fatalf("dups=%d", eng.Stats.DuplicateIDs)
	}
}

func TestReuseAfterFamilyEvictionIsFalseNegative(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.State = state.DefaultConfig()
	cfg.State.FamilyTTL = time.Minute
	eng := NewEngine(cfg)

	issue := base("e1", ts(0), schema.EventTokenIssue)
	issue.TokenFamilyID = "fam"
	issue.RefreshTokenID = "rt0"
	rot := base("e2", ts(1), schema.EventTokenRefresh)
	rot.TokenFamilyID = "fam"
	rot.ParentRefreshTokenID = "rt0"
	rot.RefreshTokenID = "rt1"
	eng.Process(issue)
	eng.Process(rot)

	later := base("e3", ts(10), schema.EventTokenRefresh)
	later.TokenFamilyID = "fam"
	later.RefreshTokenID = "rt0"
	later.ParentRefreshTokenID = "rt0"
	dets := eng.Process(later)
	if hasRule(dets, IDRefreshReuse) {
		t.Fatal("reuse after TTL eviction should not fire; this is the documented false-negative tradeoff")
	}
}

func TestClonedUAAndDeviceEvadesReplay(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	cloned := base("e2", ts(10), schema.EventSessionUse)
	cloned.IP = "198.51.100.9"
	// Same device, UA, and ASN: TTD-002 does not fire. Network rules may still fire
	// if ASN changes; this case keeps ASN stable to show the evasion.
	dets := collect(t, []schema.Event{start, cloned})
	if hasRule(dets, IDSessionReplay) {
		t.Fatalf("cloned device fingerprint should evade TTD-002: %#v", dets)
	}
}

func TestWallClockRejectsFarFuture(t *testing.T) {
	t.Parallel()
	eng := NewEngine(DefaultConfig())
	eng.EnableWallClock()
	ev := base("future", time.Now().UTC().Add(72*time.Hour), schema.EventSessionStart)
	if dets := eng.Process(ev); len(dets) != 0 {
		t.Fatalf("expected reject, got %#v", dets)
	}
	if eng.Stats.RejectedSkew != 1 {
		t.Fatalf("skew=%d", eng.Stats.RejectedSkew)
	}
}

func TestTravelJustUnderThreshold(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	// Chicago is ~1100 km from New York. Over 10 minutes that is far above 900 km/h.
	// Over 3 hours it is under the speed threshold.
	away := base("e2", ts(0).Add(3*time.Hour), schema.EventSessionUse)
	away.Lat = ptr(41.8781)
	away.Lon = ptr(-87.6298)
	dets := collect(t, []schema.Event{start, away})
	if hasRule(dets, IDImpossibleTravel) {
		t.Fatalf("slow travel should evade TTD-003: %#v", dets)
	}
}
