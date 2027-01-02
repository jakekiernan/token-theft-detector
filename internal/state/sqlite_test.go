package state

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteWALPersistsAcrossRestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	cfg := DefaultConfig()
	s, err := OpenSQLite(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mode, err := s.JournalMode()
	if err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode=%s", mode)
	}
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	sess := s.EnsureSession("sess", "user", "app", t0)
	s.AddObservation(sess, Observation{Time: t0, IP: "192.0.2.10", ASN: 7922, DeviceID: "dev"})
	sess.Fired["TTD-002"] = struct{}{}
	fam := s.EnsureFamily("fam", "user", "app", "sess", t0)
	fam.Current = "rt1"
	s.Retire(fam, "rt0")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := OpenSQLite(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	got := s2.Session("sess")
	if got == nil || got.Last.DeviceID != "dev" {
		t.Fatalf("session %+v", got)
	}
	if _, ok := got.Fired["TTD-002"]; !ok {
		t.Fatal("fired rule lost")
	}
	fam2 := s2.Family("fam")
	if fam2 == nil || fam2.Current != "rt1" || !IsRetired(fam2, "rt0") {
		t.Fatalf("family %+v", fam2)
	}
}

func TestSQLiteTTLPrune(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	cfg := DefaultConfig()
	cfg.SessionTTL = time.Minute
	cfg.FamilyTTL = time.Minute
	cfg.ClientTTL = time.Minute
	s, err := OpenSQLite(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC().Add(-2 * time.Minute)
	s.EnsureSession("old", "u", "c", t0)
	s.EnsureFamily("oldf", "u", "c", "old", t0)
	s.EnsureClient("oldc", t0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := OpenSQLite(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if s2.Session("old") == nil {
		t.Fatal("row should load before prune")
	}
	s2.EvictExpired(time.Now().UTC())
	if err := s2.Flush(); err != nil {
		t.Fatal(err)
	}
	if s2.Session("old") != nil || s2.Family("oldf") != nil || s2.Client("oldc") != nil {
		t.Fatal("expired rows survived prune")
	}
	if s2.Stats.EvictedSessions == 0 || s2.Stats.EvictedFamilies == 0 || s2.Stats.EvictedClients == 0 {
		t.Fatalf("stats %+v", s2.Stats)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	s3, err := OpenSQLite(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s3.Close() }()
	if s3.Session("old") != nil || s3.Family("oldf") != nil || s3.Client("oldc") != nil {
		t.Fatal("pruned rows returned after restart")
	}
}
