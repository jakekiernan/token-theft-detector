package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSynthEvalAndRules(t *testing.T) {
	dir := t.TempDir()
	if err := cmdSynth([]string{"--out", dir, "--format", "normalized", "--seed", "7"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdEval([]string{
		"--in", filepath.Join(dir, "events.jsonl"),
		"--labels", filepath.Join(dir, "labels.json"),
		"--format", "normalized",
	}); err != nil {
		t.Fatal(err)
	}
	if err := cmdRules(); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(dir, "keys")
	if err := cmdKeygen([]string{"--out", keyDir}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(keyDir, "set-signer.pem")); err != nil {
		t.Fatal(err)
	}
	if err := cmdDetect([]string{
		"--in", filepath.Join(dir, "events.jsonl"),
		"--format", "normalized",
	}, false); err != nil {
		t.Fatal(err)
	}
}

func TestDetectRequiresInput(t *testing.T) {
	if err := cmdDetect(nil, false); err == nil {
		t.Fatal("expected error")
	}
}
