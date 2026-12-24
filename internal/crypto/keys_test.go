package crypto

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestSignAndVerify(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("canonical payload")
	sig := Sign(kp.Private, msg)
	if err := Verify(kp.PublicKeyString(), msg, sig); err != nil {
		t.Fatal(err)
	}
	msg[0] ^= 1
	if err := Verify(kp.PublicKeyString(), msg, sig); err == nil {
		t.Fatal("expected tamper failure")
	}
}

func TestKeyPersistence(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private.key")
	if err := SavePrivateKey(path, kp.Private); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPrivateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(PublicKeyFromPrivate(loaded)) != kp.PublicKeyString() {
		t.Fatal("key mismatch")
	}
}

func TestFingerprint(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(kp.Public) == "" {
		t.Fatal("empty fingerprint")
	}
}

var _ = os.Getenv
