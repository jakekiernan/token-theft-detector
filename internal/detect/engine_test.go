package detect

import (
	"testing"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
)

func ts(minute int) time.Time {
	return time.Date(2026, 6, 1, 12, minute, 0, 0, time.UTC)
}

func ptr(v float64) *float64 { return &v }

func base(id string, t time.Time, typ schema.EventType) schema.Event {
	return schema.Event{
		EventID:   id,
		Timestamp: t,
		Source:    schema.SourceNormalized,
		EventType: typ,
		Outcome:   schema.OutcomeSuccess,
		ActorID:   "user-1",
		ClientID:  "app-web",
		SessionID: "sess-1",
		DeviceID:  "dev-1",
		UserAgent: "Mozilla/5.0",
		IP:        "192.0.2.10",
		ASN:       7922,
		Lat:       ptr(40.7128),
		Lon:       ptr(-74.0060),
	}
}

func collect(t *testing.T, events []schema.Event) []Detection {
	t.Helper()
	eng := NewEngine(DefaultConfig())
	var out []Detection
	for _, ev := range events {
		out = append(out, eng.Process(ev)...)
	}
	return out
}

func hasRule(dets []Detection, id string) bool {
	for _, d := range dets {
		if d.RuleID == id {
			return true
		}
	}
	return false
}

func TestRefreshReuseAfterRotation(t *testing.T) {
	t.Parallel()
	issue := base("e1", ts(0), schema.EventTokenIssue)
	issue.TokenFamilyID = "fam"
	issue.RefreshTokenID = "rt0"
	rot := base("e2", ts(5), schema.EventTokenRefresh)
	rot.TokenFamilyID = "fam"
	rot.ParentRefreshTokenID = "rt0"
	rot.RefreshTokenID = "rt1"
	reuse := base("e3", ts(8), schema.EventTokenRefresh)
	reuse.TokenFamilyID = "fam"
	reuse.ParentRefreshTokenID = "rt0"
	reuse.RefreshTokenID = "rt0"
	dets := collect(t, []schema.Event{issue, rot, reuse})
	if !hasRule(dets, IDRefreshReuse) {
		t.Fatal(dets)
	}
}

func TestLegitimateRotationDoesNotFire(t *testing.T) {
	t.Parallel()
	issue := base("e1", ts(0), schema.EventTokenIssue)
	issue.TokenFamilyID = "fam"
	issue.RefreshTokenID = "rt0"
	rot := base("e2", ts(5), schema.EventTokenRefresh)
	rot.TokenFamilyID = "fam"
	rot.ParentRefreshTokenID = "rt0"
	rot.RefreshTokenID = "rt1"
	dets := collect(t, []schema.Event{issue, rot})
	if hasRule(dets, IDRefreshReuse) {
		t.Fatal(dets)
	}
}

func TestSessionReplayNewDevice(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	replay := base("e2", ts(10), schema.EventSessionUse)
	replay.DeviceID = "dev-attacker"
	dets := collect(t, []schema.Event{start, replay})
	if !hasRule(dets, IDSessionReplay) {
		t.Fatal(dets)
	}
}

func TestUAChangeAloneIsNotReplay(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	use := base("e2", ts(10), schema.EventSessionUse)
	use.UserAgent = "Mozilla/5.0 Chrome/121"
	dets := collect(t, []schema.Event{start, use})
	if hasRule(dets, IDSessionReplay) {
		t.Fatal(dets)
	}
}

func TestImpossibleTravel(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	away := base("e2", ts(10), schema.EventSessionUse)
	away.Lat = ptr(35.6762)
	away.Lon = ptr(139.6503)
	away.ASN = 2516
	back := base("e3", ts(12), schema.EventSessionUse)
	dets := collect(t, []schema.Event{start, away, back})
	if !hasRule(dets, IDImpossibleTravel) {
		t.Fatal(dets)
	}
}

func TestImpossibleTravelIdentityChange(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	away := base("e2", ts(10), schema.EventSessionUse)
	away.Lat = ptr(35.6762)
	away.Lon = ptr(139.6503)
	away.ASN = 2516
	away.DeviceID = "dev-attacker"
	dets := collect(t, []schema.Event{start, away})
	if !hasRule(dets, IDImpossibleTravel) {
		t.Fatal(dets)
	}
}

func TestSlowReturnAfterTravelDoesNotFire(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	away := base("e2", ts(0).Add(14*time.Hour), schema.EventSessionUse)
	away.Lat = ptr(35.6762)
	away.Lon = ptr(139.6503)
	away.ASN = 2516
	back := base("e3", ts(0).Add(28*time.Hour), schema.EventSessionUse)
	dets := collect(t, []schema.Event{start, away, back})
	if hasRule(dets, IDImpossibleTravel) {
		t.Fatal(dets)
	}
}

func TestVPNHopIsNotImpossibleTravel(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	away := base("e2", ts(2), schema.EventSessionUse)
	away.Lat = ptr(35.6762)
	away.Lon = ptr(139.6503)
	away.ASN = 2516
	away.IP = "203.0.113.40"
	stay := base("e3", ts(20), schema.EventSessionUse)
	stay.Lat = ptr(35.6762)
	stay.Lon = ptr(139.6503)
	stay.ASN = 2516
	stay.IP = "203.0.113.40"
	dets := collect(t, []schema.Event{start, away, stay})
	if hasRule(dets, IDImpossibleTravel) {
		t.Fatal(dets)
	}
	if hasRule(dets, IDConcurrentNet) {
		t.Fatal(dets)
	}
}

func TestConcurrentASN(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	other := base("e2", ts(1), schema.EventSessionUse)
	other.ASN = 16509
	other.IP = "198.51.100.9"
	back := base("e3", ts(2), schema.EventSessionUse)
	dets := collect(t, []schema.Event{start, other, back})
	if !hasRule(dets, IDConcurrentNet) {
		t.Fatal(dets)
	}
}

func TestConcurrentASNIdentityChange(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	other := base("e2", ts(1), schema.EventSessionUse)
	other.ASN = 16509
	other.IP = "198.51.100.9"
	other.DeviceID = "dev-attacker"
	dets := collect(t, []schema.Event{start, other})
	if !hasRule(dets, IDConcurrentNet) {
		t.Fatal(dets)
	}
}

func TestMobileHandoffIsNotConcurrent(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	hop := base("e2", ts(1), schema.EventSessionUse)
	hop.ASN = 21928
	hop.IP = "192.0.2.81"
	stay := base("e3", ts(20), schema.EventSessionUse)
	stay.ASN = 21928
	stay.IP = "192.0.2.81"
	dets := collect(t, []schema.Event{start, hop, stay})
	if hasRule(dets, IDConcurrentNet) {
		t.Fatal(dets)
	}
}

func TestSingleASNHopIsNotConcurrent(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	other := base("e2", ts(1), schema.EventSessionUse)
	other.ASN = 16509
	other.IP = "198.51.100.9"
	dets := collect(t, []schema.Event{start, other})
	if hasRule(dets, IDConcurrentNet) {
		t.Fatal(dets)
	}
}

func TestUseAfterLogout(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	logout := base("e2", ts(5), schema.EventLogout)
	use := base("e3", ts(10), schema.EventSessionUse)
	dets := collect(t, []schema.Event{start, logout, use})
	if !hasRule(dets, IDUseAfterRevoke) {
		t.Fatal(dets)
	}
}

func TestUseWithinRevokeSkewIgnored(t *testing.T) {
	t.Parallel()
	start := base("e1", ts(0), schema.EventSessionStart)
	logout := base("e2", ts(5), schema.EventLogout)
	use := base("e3", ts(6), schema.EventSessionUse)
	dets := collect(t, []schema.Event{start, logout, use})
	if hasRule(dets, IDUseAfterRevoke) {
		t.Fatal(dets)
	}
}

func TestMintBurst(t *testing.T) {
	t.Parallel()
	eng := NewEngine(DefaultConfig())
	var dets []Detection
	for i := 0; i < 25; i++ {
		ev := base("burst-"+string(rune('a'+i)), ts(0).Add(time.Duration(i)*time.Second), schema.EventTokenIssue)
		ev.SessionID = "s"
		ev.TokenFamilyID = "f"
		ev.RefreshTokenID = "r"
		dets = append(dets, eng.Process(ev)...)
	}
	if !hasRule(dets, IDMintBurst) {
		t.Fatal(dets)
	}
}

func TestCatalogComplete(t *testing.T) {
	t.Parallel()
	if len(Catalog()) != 6 {
		t.Fatalf("catalog size %d", len(Catalog()))
	}
	for _, r := range Catalog() {
		if r.ID == "" || r.Description == "" || r.Rationale == "" || len(r.Tunables) == 0 {
			t.Fatalf("incomplete rule: %+v", r)
		}
	}
}
