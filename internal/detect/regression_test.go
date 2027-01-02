package detect

import (
	"testing"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

func refresh(id string, at time.Time, parent, minted string) schema.Event {
	ev := base(id, at, schema.EventTokenRefresh)
	ev.TokenFamilyID = "fam"
	ev.ParentRefreshTokenID = parent
	ev.RefreshTokenID = minted
	return ev
}

// An IdP without reuse detection accepts the retired token and mints a new one.
func TestAcceptedReplayFires(t *testing.T) {
	t.Parallel()
	issue := base("e1", ts(0), schema.EventTokenIssue)
	issue.TokenFamilyID = "fam"
	issue.RefreshTokenID = "rt0"
	dets := collect(t, []schema.Event{
		issue,
		refresh("e2", ts(5), "rt0", "rt1"),
		refresh("e3", ts(8), "rt0", "rt2"),
	})
	if !hasRule(dets, IDRefreshReuse) {
		t.Fatal("replay of a retired token that minted a new one was missed")
	}
}

func TestRepeatedRotationDoesNotFire(t *testing.T) {
	t.Parallel()
	issue := base("e1", ts(0), schema.EventTokenIssue)
	issue.TokenFamilyID = "fam"
	issue.RefreshTokenID = "rt0"
	dets := collect(t, []schema.Event{
		issue,
		refresh("e2", ts(5), "rt0", "rt1"),
		refresh("e3", ts(10), "rt1", "rt2"),
		refresh("e4", ts(15), "rt2", "rt3"),
	})
	if hasRule(dets, IDRefreshReuse) {
		t.Fatal(dets)
	}
}

// A feed that is quiet for more than MaxFutureSkew must resume.
func TestQuietGapDoesNotStall(t *testing.T) {
	t.Parallel()
	eng := NewEngine(DefaultConfig())
	eng.EnableWallClock()
	eng.now = func() time.Time { return ts(0).Add(100 * time.Hour) }
	for i, hours := range []int{0, 1, 26, 27, 90} {
		ev := base(string(rune('a'+i)), ts(0).Add(time.Duration(hours)*time.Hour), schema.EventSessionUse)
		eng.Process(ev)
	}
	if eng.Stats.Processed != 5 || eng.Stats.RejectedSkew != 0 {
		t.Fatalf("processed=%d rejected=%d", eng.Stats.Processed, eng.Stats.RejectedSkew)
	}
}
