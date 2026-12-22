package commands

import (
	"encoding/hex"
	"testing"
)

func TestNTOWF(t *testing.T) {
	// Well-known NT hash of "password".
	const want = "8846f7eaee8fb117ad06bdd830b7586c"
	if got := hex.EncodeToString(ntowf("password")); got != want {
		t.Fatalf("ntowf(password) = %s, want %s", got, want)
	}
}

func TestEncryptHashWithHash(t *testing.T) {
	// 16 bytes out, and encrypting under a key is reversible-shaped (just sanity
	// on length and determinism; the real check is the live WRONG_PASSWORD path).
	data := ntowf("old")
	key := ntowf("new")
	a, err := encryptHashWithHash(data, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 16 {
		t.Fatalf("len = %d, want 16", len(a))
	}
	b, _ := encryptHashWithHash(data, key)
	if hex.EncodeToString(a) != hex.EncodeToString(b) {
		t.Fatal("not deterministic")
	}
}
