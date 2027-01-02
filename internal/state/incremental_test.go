package state

import (
	"path/filepath"
	"testing"
	"time"
)

func TestFlushWritesOnlyChangedRows(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := OpenSQLite(path, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s.EnsureSession("a", "u", "c", t0)
	s.EnsureSession("b", "u", "c", t0)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if !s.pending.empty() {
		t.Fatal("rows still pending after a flush")
	}
	s.EnsureSession("b", "u", "c", t0.Add(time.Minute)).RevokedAt = t0.Add(time.Minute)
	if len(s.pending.sessions) != 1 {
		t.Fatalf("pending sessions=%d", len(s.pending.sessions))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := OpenSQLite(path, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = got.Close() }()
	if got.Session("a") == nil || got.Session("b") == nil || got.Session("b").RevokedAt.IsZero() {
		t.Fatalf("a=%+v b=%+v", got.Session("a"), got.Session("b"))
	}
}

func TestFailedFlushKeepsRowsPending(t *testing.T) {
	t.Parallel()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "state.db"), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	s.EnsureSession("a", "u", "c", time.Now())
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(); err == nil {
		t.Fatal("expected an error from a closed database")
	}
	if len(s.pending.sessions) != 1 {
		t.Fatal("failed rows were dropped")
	}
}
