package redact

import "testing"

func TestID(t *testing.T) {
	t.Parallel()
	if ID("") != "" {
		t.Fatal("empty")
	}
	a := ID("session-1")
	b := ID("session-1")
	if a != b || len(a) != 12 {
		t.Fatalf("got %q", a)
	}
	if ID("session-2") == a {
		t.Fatal("collision on trivial inputs")
	}
}
