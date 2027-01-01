package ssf

import (
	"path/filepath"
	"testing"
)

func TestWriteAndLoadKeys(t *testing.T) {
	t.Parallel()
	kp, err := GenerateKey("kid-1")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := WriteKeyPair(dir, kp); err != nil {
		t.Fatal(err)
	}
	priv, err := LoadPrivateKey(filepath.Join(dir, "set-signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(filepath.Join(dir, "set-signer.pub.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !priv.Equal(kp.Private) {
		t.Fatal("private key mismatch")
	}
	if !pub.Equal(&kp.Private.PublicKey) {
		t.Fatal("public key mismatch")
	}
}

func TestPushRejectsNonLoopback(t *testing.T) {
	t.Parallel()
	if err := Push(nil, "http://example.com/events", "tok"); err == nil {
		t.Fatal("expected loopback restriction")
	}
	if err := Push(nil, "file:///tmp/x", "tok"); err == nil {
		t.Fatal("expected scheme restriction")
	}
}
