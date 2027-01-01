package state

import (
	"testing"
	"time"
)

func TestTTLEvictionAndClientMintCap(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.SessionTTL = time.Minute
	cfg.FamilyTTL = time.Minute
	cfg.ClientTTL = time.Minute
	cfg.MaxMintTimestampsPerClient = 3
	s := New(cfg)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.EnsureSession("s", "u", "c", t0)
	s.EnsureFamily("f", "u", "c", "s", t0)
	cl := s.EnsureClient("c", t0)
	s.RecordMint(cl, t0, time.Hour)
	s.RecordMint(cl, t0.Add(time.Second), time.Hour)
	s.RecordMint(cl, t0.Add(2*time.Second), time.Hour)
	s.RecordMint(cl, t0.Add(3*time.Second), time.Hour)
	if s.Stats.CappedMints == 0 {
		t.Fatal("expected mint cap")
	}
	s.EvictExpired(t0.Add(2 * time.Minute))
	if s.Session("s") != nil || s.Family("f") != nil || s.Client("c") != nil {
		t.Fatal("expected TTL eviction")
	}
	sessN, famN, cliN := s.Counts()
	if sessN+famN+cliN != 0 {
		t.Fatalf("counts %d %d %d", sessN, famN, cliN)
	}
}

func TestObservationRing(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.MaxObservationsPerSession = 2
	s := New(cfg)
	sess := s.EnsureSession("s", "u", "c", time.Now())
	s.AddObservation(sess, Observation{IP: "1"})
	s.AddObservation(sess, Observation{IP: "2"})
	s.AddObservation(sess, Observation{IP: "3"})
	if len(sess.Observations) != 2 || sess.Observations[0].IP != "2" {
		t.Fatalf("%+v", sess.Observations)
	}
}
