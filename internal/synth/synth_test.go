package synth

import (
	"path/filepath"
	"testing"

	"github.com/jakekiernan/token-theft-detector/internal/adapter"
)

func TestGenerateDeterministicAndLabeled(t *testing.T) {
	t.Parallel()
	a := Generate(DefaultOptions())
	b := Generate(DefaultOptions())
	if len(a.Events) == 0 || len(a.Labels) == 0 {
		t.Fatal("empty dataset")
	}
	if len(a.Events) != len(b.Events) || a.Events[0].EventID != b.Events[0].EventID {
		t.Fatal("generator is not deterministic")
	}
	other := Generate(Options{Seed: 7, Users: 40, BenignSessions: 80, AttacksPerRule: 8, Start: DefaultOptions().Start})
	same := len(other.Events) == len(a.Events)
	if same {
		for i := range a.Events {
			if !a.Events[i].Timestamp.Equal(other.Events[i].Timestamp) || a.Events[i].City != other.Events[i].City || a.Events[i].ASN != other.Events[i].ASN {
				same = false
				break
			}
		}
	}
	if same {
		t.Fatal("different seeds produced the same dataset")
	}
	seen := map[string]int{}
	for _, lab := range a.Labels {
		seen[lab.RuleID]++
	}
	for _, id := range []string{"TTD-001", "TTD-002", "TTD-003", "TTD-004", "TTD-005", "TTD-006"} {
		if seen[id] == 0 {
			t.Fatalf("missing labels for %s", id)
		}
	}
}

func TestWriteAndAdaptOktaEntra(t *testing.T) {
	t.Parallel()
	ds := Generate(Options{Seed: 1, Users: 4, BenignSessions: 4, AttacksPerRule: 1})
	dir := t.TempDir()
	if err := WriteJSONL(filepath.Join(dir, "okta"), "okta", ds); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSONL(filepath.Join(dir, "entra"), "entra", ds); err != nil {
		t.Fatal(err)
	}
	okta, err := adapter.Parse(mustOpen(t, filepath.Join(dir, "okta", "events.jsonl")), adapter.FormatOkta)
	if err != nil {
		t.Fatal(err)
	}
	if len(okta.Errors) != 0 {
		t.Fatalf("okta errors: %#v", okta.Errors)
	}
	entra, err := adapter.Parse(mustOpen(t, filepath.Join(dir, "entra", "events.jsonl")), adapter.FormatEntra)
	if err != nil {
		t.Fatal(err)
	}
	if len(entra.Errors) != 0 {
		t.Fatalf("entra errors: %#v", entra.Errors)
	}
	if len(okta.Events) != len(ds.Events) || len(entra.Events) != len(ds.Events) {
		t.Fatalf("round trip counts okta=%d entra=%d want %d", len(okta.Events), len(entra.Events), len(ds.Events))
	}
}
