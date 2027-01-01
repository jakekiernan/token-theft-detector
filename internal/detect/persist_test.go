package detect

import (
	"path/filepath"
	"testing"

	"github.com/jakekiernan/token-theft-detector/internal/schema"
	"github.com/jakekiernan/token-theft-detector/internal/state"
)

func TestSQLiteRestartKeepsRefreshReuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	store, err := state.OpenSQLite(path, state.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngineWithStore(DefaultConfig(), store)
	issue := base("e1", ts(0), schema.EventTokenIssue)
	issue.TokenFamilyID = "fam"
	issue.RefreshTokenID = "rt0"
	rot := base("e2", ts(5), schema.EventTokenRefresh)
	rot.TokenFamilyID = "fam"
	rot.ParentRefreshTokenID = "rt0"
	rot.RefreshTokenID = "rt1"
	if dets := eng.Process(issue); len(dets) != 0 {
		t.Fatal(dets)
	}
	if dets := eng.Process(rot); len(dets) != 0 {
		t.Fatal(dets)
	}
	if err := eng.Close(); err != nil {
		t.Fatal(err)
	}

	store2, err := state.OpenSQLite(path, state.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	eng2 := NewEngineWithStore(DefaultConfig(), store2)
	defer func() { _ = eng2.Close() }()
	reuse := base("e3", ts(8), schema.EventTokenRefresh)
	reuse.TokenFamilyID = "fam"
	reuse.ParentRefreshTokenID = "rt0"
	reuse.RefreshTokenID = "rt0"
	dets := eng2.Process(reuse)
	if !hasRule(dets, IDRefreshReuse) {
		t.Fatal(dets)
	}
}
