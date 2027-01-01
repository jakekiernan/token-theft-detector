package state

import (
	"testing"
	"time"
)

func TestCapEvictsOldestSession(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.MaxSessions = 2
	s := New(cfg)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.EnsureSession("a", "u", "c", t0)
	s.EnsureSession("b", "u", "c", t0.Add(time.Second))
	s.EnsureSession("c", "u", "c", t0.Add(2*time.Second))
	if s.Session("a") != nil {
		t.Fatal("oldest session should have been evicted")
	}
	if s.Session("c") == nil {
		t.Fatal("newest session missing")
	}
	if s.Stats.EvictedSessions == 0 {
		t.Fatal("expected eviction count")
	}
}

func TestRetireRing(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.MaxRetiredTokensPerFamily = 2
	s := New(cfg)
	fam := s.EnsureFamily("f", "u", "c", "s", time.Now())
	s.Retire(fam, "t1")
	s.Retire(fam, "t2")
	s.Retire(fam, "t3")
	if IsRetired(fam, "t1") {
		t.Fatal("oldest retired token should have been dropped")
	}
	if !IsRetired(fam, "t3") {
		t.Fatal("newest retired token missing")
	}
}
